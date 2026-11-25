<#
.SYNOPSIS
    Measures what the data-channel protection costs: runs `transport bench` with the packet
    AEAD and the ESI permutation each on or off (four combinations), interleaved round by
    round, and prints warm goodput per combination relative to full protection.

.EXAMPLE
    cargo build --release -p transport --features insecure-bench --target-dir target\insecure
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-crypto.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-crypto.ps1 -Rounds 3 -OnlyList loopback -NormalExe target\release\transport.exe

.NOTES
    Needs a build with the `insecure-bench` feature, kept in its own target directory so the
    normal release binary is not replaced. -NormalExe adds the normal build (always fully
    protected) as a fifth variant, to show the feature's switch checks cost nothing.
    Goodput is averaged over the warm transfers (all but the first of each session); single
    runs vary by about +-10%, hence the interleaving. -Extra is passed to every run (e.g.
    "--socket-buffer 32M"). Takes roughly Rounds x scenarios x variants x 6 s.
#>
param(
    [int]$Rounds = 5,
    [int]$Repeat = 3,
    [string]$Size = "256M",
    # Comma-separated scenario names; empty runs all.
    [string]$OnlyList = "",
    [string]$Exe = (Join-Path $PSScriptRoot "..\target\insecure\release\transport.exe"),
    [string]$NormalExe = "",
    [string]$Extra = ""
)

$scenarios = [ordered]@{
    "loopback"        = ""
    "loopback-loss10" = "--loss 0.1"
    "rtt50"           = "--delay 25ms"
}
$variants = [ordered]@{
    "aead+perm" = @($Exe, "")
    "aead only" = @($Exe, "--insecure-no-permutation")
    "perm only" = @($Exe, "--insecure-no-aead")
    "none"      = @($Exe, "--insecure-no-aead --insecure-no-permutation")
}
if ($NormalExe) { $variants["normal build"] = @($NormalExe, "") }
$only = @($OnlyList -split "," | Where-Object { $_ })

function Split-Args([string]$text) { @($text -split " " | Where-Object { $_ }) }

$results = @{}
for ($round = 0; $round -lt $Rounds; $round++) {
    foreach ($scenario in $scenarios.Keys) {
        if ($only.Count -gt 0 -and -not ($only -contains $scenario)) { continue }
        foreach ($variant in $variants.Keys) {
            $arguments = @("--log", "error", "bench", "--size", $Size, "--repeat", "$Repeat") +
                (Split-Args $scenarios[$scenario]) + (Split-Args $variants[$variant][1]) + (Split-Args $Extra)
            $out = & $variants[$variant][0] @arguments 2>&1 | Out-String -Width 4000
            $goodput = @([regex]::Matches($out, "s: ([0-9.]+) (Gbit|Mbit)/s goodput") | ForEach-Object {
                $value = [double]$_.Groups[1].Value
                if ($_.Groups[2].Value -eq "Mbit") { $value / 1000 } else { $value }
            })
            if ($goodput.Count -lt 2) { Write-Host "$scenario / $variant FAILED:`n$out"; continue }
            $key = "$scenario|$variant"
            if (-not $results.ContainsKey($key)) { $results[$key] = @() }
            $results[$key] += $goodput[1..($goodput.Count - 1)]
        }
    }
}

$rows = @()
foreach ($scenario in $scenarios.Keys) {
    $baseline = $null
    foreach ($variant in $variants.Keys) {
        $values = $results["$scenario|$variant"]
        if (-not $values) { continue }
        $mean = ($values | Measure-Object -Average).Average
        $sd = [math]::Sqrt((($values | ForEach-Object { ($_ - $mean) * ($_ - $mean) }) | Measure-Object -Sum).Sum / [math]::Max(1, $values.Count - 1))
        if ($null -eq $baseline) { $baseline = $mean }
        $rows += [pscustomobject]@{
            scenario  = $scenario
            variant   = $variant
            gbps_warm = [math]::Round($mean, 2)
            sd        = [math]::Round($sd, 2)
            n         = $values.Count
            vs_full   = "{0:+0.0;-0.0;0.0}%" -f (($mean / $baseline - 1) * 100)
        }
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
