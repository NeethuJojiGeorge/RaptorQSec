<#
.SYNOPSIS
    Compares packet corruption with the same rate of random loss: runs `transport bench` on an
    emulated path without impairment, with random loss p and with corruption p (one flipped
    bit per corrupted packet, in both directions, like netem's `corrupt`), interleaved round
    by round, and prints per variant the warm goodput, symbols received beyond K, observed
    loss and the datagrams the client rejected per transfer.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1 -Rate 0.05 -Rounds 5 -OnlyList rtt50
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1 -InsecureExe target\insecure\release\transport.exe

.NOTES
    The data channel's AEAD rejects every corrupted packet before its symbol is used, so
    corruption p should cost what loss p costs. -InsecureExe (a build with the `insecure-bench`
    feature) adds corruption without the AEAD for comparison: nothing detects corruption
    then, raptorq decodes corrupted symbols into wrong blocks, and transfers fail (a block
    does not match the expected random stream, or a corrupted packet number stalls the replay
    window until the stall timeout, 5 s here); its row counts the failed sessions and the
    first error is printed. -Extra is passed to every run. Takes roughly
    Rounds x paths x variants x 6 s.
#>
param(
    [int]$Rounds = 3,
    [int]$Repeat = 4,
    [string]$Size = "256M",
    [double]$Rate = 0.02,
    # Comma-separated path names; empty runs all.
    [string]$OnlyList = "",
    [string]$Exe = "",
    [string]$InsecureExe = "",
    [string]$Extra = ""
)
if (-not $Exe) { $Exe = Join-Path $PSScriptRoot "..\target\release\transport.exe" }
if (-not (Test-Path $Exe)) { Write-Error "no transport binary at $Exe (cargo build --release -p transport)"; exit 1 }
if ($InsecureExe -and -not (Test-Path $InsecureExe)) { Write-Error "no insecure-bench build at $InsecureExe"; exit 1 }

$rateText = $Rate.ToString([System.Globalization.CultureInfo]::InvariantCulture)
# Every variant runs on the same emulated path, so they differ only in the impairment.
$paths = [ordered]@{
    "rtt2"  = "--delay 1ms"
    "rtt50" = "--delay 25ms"
}
$variants = [ordered]@{
    "clean"              = @($Exe, "")
    "loss $rateText"     = @($Exe, "--loss $rateText")
    "corrupt $rateText"  = @($Exe, "--corrupt $rateText")
}
if ($InsecureExe) {
    $variants["corrupt $rateText, no AEAD"] = @($InsecureExe, "--corrupt $rateText --insecure-no-aead --stall-timeout 5s")
}
$only = @($OnlyList -split "," | Where-Object { $_ })

function Split-Args([string]$text) { @($text -split " " | Where-Object { $_ }) }
function Get-Numbers([string]$out, [string]$pattern) {
    @([regex]::Matches($out, $pattern) | ForEach-Object {
        [double]::Parse($_.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture)
    })
}
function Get-Stats($values) {
    # Not `-not $values`: a one-element array holding 0 is falsy.
    $values = @($values)
    if ($values.Count -eq 0) { return @{ mean = $null; sd = $null; n = 0 } }
    $mean = ($values | Measure-Object -Average).Average
    $sum = 0.0
    foreach ($v in $values) { $sum += ($v - $mean) * ($v - $mean) }
    @{ mean = $mean; sd = [math]::Sqrt($sum / [math]::Max(1, $values.Count - 1)); n = $values.Count }
}

$results = @{}
for ($round = 1; $round -le $Rounds; $round++) {
    foreach ($path in $paths.Keys) {
        if ($only.Count -gt 0 -and -not ($only -contains $path)) { continue }
        foreach ($variant in $variants.Keys) {
            $key = "$path|$variant"
            if (-not $results.ContainsKey($key)) {
                $results[$key] = @{ warm = @(); beyond = @(); loss = @(); rejected = 0; transfers = 0; failed = 0; error = "" }
            }
            $entry = $results[$key]
            $arguments = @("--log", "error", "bench", "--size", $Size, "--repeat", "$Repeat") +
                (Split-Args $paths[$path]) + (Split-Args $variants[$variant][1]) + (Split-Args $Extra)
            $out = & $variants[$variant][0] @arguments 2>&1 | Out-String -Width 4000
            $code = $LASTEXITCODE
            $goodput = @([regex]::Matches($out, "s: ([0-9.]+) (Gbit|Mbit)/s goodput") | ForEach-Object {
                $value = [double]::Parse($_.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture)
                if ($_.Groups[2].Value -eq "Mbit") { $value / 1000 } else { $value }
            })
            if ($code -ne 0 -or $goodput.Count -lt $Repeat) {
                $entry.failed++
                if (-not $entry.error) {
                    $line = ($out -split "`n" | Where-Object { $_ -match "(?i)error|panicked" } | Select-Object -First 1)
                    if ($line) { $entry.error = $line.Trim().Substring(0, [math]::Min(120, $line.Trim().Length)) }
                }
                Write-Host "round $round/$Rounds $path / ${variant}: FAILED ($($entry.error))"
                continue
            }
            $beyond = Get-Numbers $out "\(\+?(-?[0-9.]+)% vs source symbols\)"
            $loss = Get-Numbers $out "observed loss ([0-9.]+)%"
            $entry.warm += $goodput[1..($goodput.Count - 1)]
            if ($beyond.Count -gt 1) { $entry.beyond += $beyond[1..($beyond.Count - 1)] }
            if ($loss.Count -gt 1) { $entry.loss += $loss[1..($loss.Count - 1)] }
            $entry.rejected += ((Get-Numbers $out "client rejected ([0-9]+) datagrams") | Measure-Object -Sum).Sum
            $entry.transfers += $goodput.Count
            Write-Host ("round $round/$Rounds $path / ${variant}: " + (($goodput | ForEach-Object { "{0:N2}" -f $_ }) -join " ") + " Gbit/s")
        }
    }
}

$rows = @()
foreach ($path in $paths.Keys) {
    $baseline = $null
    foreach ($variant in $variants.Keys) {
        $entry = $results["$path|$variant"]
        if (-not $entry) { continue }
        $g = Get-Stats $entry.warm
        $b = Get-Stats $entry.beyond
        $l = Get-Stats $entry.loss
        $row = [ordered]@{ path = $path; variant = $variant; gbps_warm = "-"; sd = "-"; n = $g.n; vs_clean = "-"; beyondK = "-"; loss = "-"; "rejected/transfer" = "-"; failed = $entry.failed }
        if ($g.n -gt 0) {
            if ($null -eq $baseline) { $baseline = $g.mean }
            $row.gbps_warm = "{0:N2}" -f $g.mean
            $row.sd = "{0:N2}" -f $g.sd
            $row.vs_clean = "{0:+0.0;-0.0;0.0}%" -f (($g.mean / $baseline - 1) * 100)
            if ($b.n -gt 0) { $row.beyondK = "{0:N2}%" -f $b.mean }
            if ($l.n -gt 0) { $row.loss = "{0:N2}%" -f $l.mean }
            $row."rejected/transfer" = "{0:N0}" -f ($entry.rejected / [math]::Max(1, $entry.transfers))
        }
        $rows += [pscustomobject]$row
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
foreach ($key in $results.Keys) {
    if ($results[$key].error) { "first error of ${key}: $($results[$key].error)" }
}
