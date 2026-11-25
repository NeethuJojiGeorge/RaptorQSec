<#
.SYNOPSIS
    Runs `transport bench` over a fixed matrix of emulated network paths and prints mean
    goodput, symbols received beyond K and total overhead per scenario.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-matrix.ps1 -Label main
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-matrix.ps1 -OnlyList "rtt50,rtt100-loss2" -Extra "--interleave 4"
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-matrix.ps1 -Exe ..\other-worktree\target\release\transport.exe

.NOTES
    Build first: cargo build --release -p transport. Means include the first transfer of each
    session (rate-controller startup). Single runs vary by about +-10% on a busy machine;
    compare configurations back to back.
#>
param(
    [string]$Label = "run",
    [int]$Repeat = 4,
    [string]$Size = "256M",
    # Comma-separated scenario names; empty runs all.
    [string]$OnlyList = "",
    # Extra arguments passed to every bench run.
    [string]$Extra = "",
    [string]$Exe = (Join-Path $PSScriptRoot "..\target\release\transport.exe")
)

$scenarios = [ordered]@{
    "loopback"         = ""
    "rtt50"            = "--delay 25ms"
    "rtt100-loss2"     = "--delay 50ms --loss 0.02"
    "rtt100-loss10"    = "--delay 50ms --loss 0.1"
    "rtt50-burst1ms"   = "--delay 25ms --loss 0.02 --loss-burst 1ms"
    "rtt50-cjit-loss2" = "--delay 25ms --jitter 5ms --jitter-time 20ms --loss 0.02"
    "rtt50-jit5-loss2" = "--delay 25ms --jitter 5ms --loss 0.02"
    # A 1 Gbit/s bottleneck with its 1000-packet queue: pacing above it only overflows.
    "rtt50-bneck1g"       = "--delay 25ms --link-rate 1G"
    "rtt50-bneck1g-loss2" = "--delay 25ms --loss 0.02 --link-rate 1G"
}
$only = @($OnlyList -split "," | Where-Object { $_ })

function Split-Args([string]$text) { @($text -split " " | Where-Object { $_ }) }

$rows = @()
foreach ($name in $scenarios.Keys) {
    if ($only.Count -gt 0 -and -not ($only -contains $name)) { continue }
    $arguments = @("--log", "error", "bench", "--size", $Size, "--repeat", "$Repeat") +
        (Split-Args $scenarios[$name]) + (Split-Args $Extra)
    $out = & $Exe @arguments 2>&1 | Out-String -Width 4000
    $goodput = @(); $beyond = @(); $overhead = @()
    foreach ($m in [regex]::Matches($out, "s: ([0-9.]+) (Gbit|Mbit)/s goodput")) {
        $value = [double]$m.Groups[1].Value
        if ($m.Groups[2].Value -eq "Mbit") { $value = $value / 1000 }
        $goodput += $value
    }
    foreach ($m in [regex]::Matches($out, "\(([+-][0-9.]+)% vs source symbols\)")) { $beyond += [double]$m.Groups[1].Value }
    foreach ($m in [regex]::Matches($out, "overhead ([0-9.]+)%")) { $overhead += [double]$m.Groups[1].Value }
    if ($goodput.Count -eq 0) { Write-Host "$name FAILED:`n$out"; continue }
    $rows += [pscustomobject]@{
        label       = $Label
        scenario    = $name
        gbps_mean   = [math]::Round(($goodput | Measure-Object -Average).Average, 2)
        gbps_runs   = ($goodput | ForEach-Object { $_.ToString("0.00") }) -join " "
        beyondK     = [math]::Round(($beyond | Measure-Object -Average).Average, 2)
        beyond_runs = ($beyond | ForEach-Object { $_.ToString("0.00") }) -join " "
        overhead    = [math]::Round(($overhead | Measure-Object -Average).Average, 2)
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
