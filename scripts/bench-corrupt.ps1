<#
.SYNOPSIS
    Measures what packet corruption costs with and without the data-channel protection: runs
    `transport bench` on emulated paths without impairment, with random loss p and with
    corruption p (one flipped bit per corrupted packet, in both directions, like netem's
    `corrupt`), each with the packet AEAD and the ESI permutation on or off (the four
    combinations of bench-crypto), interleaved round by round. Prints per combination the warm
    goodput, relative to full protection under the same impairment (vs_full) and to the same
    protection without impairment (vs_clean), symbols received beyond K, observed loss, the
    datagrams the client rejected per transfer and the failed sessions.

.EXAMPLE
    cargo build --release -p transport --features insecure-bench --target-dir target\insecure
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1 -Rate 0.05 -Rounds 5 -OnlyList rtt50 -NormalExe target\release\transport.exe

.NOTES
    Needs a build with the `insecure-bench` feature, kept in its own target directory; every
    row runs it, so rows differ only in impairment and switches. -NormalExe adds the normal
    build (always fully protected). With the AEAD every corrupted packet is rejected before its
    symbol is used, so corruption p should cost what loss p costs. Without it nothing detects
    corruption: raptorq decodes corrupted symbols into wrong blocks and transfers fail (a block
    does not match the expected random stream, or a corrupted packet number stalls the replay
    window until the stall timeout, 5 s with corruption); those rows count the failed
    sessions, and the first error of each is printed. -Extra is passed to every run. Takes
    roughly Rounds x paths x 12 x 6 s (about 7 minutes by default).
#>
param(
    [int]$Rounds = 3,
    [int]$Repeat = 4,
    [string]$Size = "256M",
    [double]$Rate = 0.02,
    # Comma-separated path names; empty runs all.
    [string]$OnlyList = "",
    [string]$Exe = "",
    [string]$NormalExe = "",
    [string]$Extra = ""
)
if (-not $Exe) { $Exe = Join-Path $PSScriptRoot "..\target\insecure\release\transport.exe" }
if (-not (Test-Path $Exe)) {
    Write-Error "no insecure-bench build at $Exe (cargo build --release -p transport --features insecure-bench --target-dir target\insecure)"
    exit 1
}
if ($NormalExe -and -not (Test-Path $NormalExe)) { Write-Error "no transport binary at $NormalExe"; exit 1 }

$rateText = $Rate.ToString([System.Globalization.CultureInfo]::InvariantCulture)
# Every run of a path uses the same emulated delay.
$paths = [ordered]@{
    "rtt2"  = "--delay 1ms"
    "rtt50" = "--delay 25ms"
}
# The first is the baseline of vs_clean.
$impairments = [ordered]@{
    "clean"             = ""
    "loss $rateText"    = "--loss $rateText"
    "corrupt $rateText" = "--corrupt $rateText --stall-timeout 5s"
}
# The first is the baseline of vs_full.
$protections = [ordered]@{
    "aead+perm" = @($Exe, "")
    "aead only" = @($Exe, "--insecure-no-permutation")
    "perm only" = @($Exe, "--insecure-no-aead")
    "none"      = @($Exe, "--insecure-no-aead --insecure-no-permutation")
}
if ($NormalExe) { $protections["normal build"] = @($NormalExe, "") }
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
# $mean relative to $baseline in percent, or "-" if either is missing.
function Get-Relative($mean, $baseline) {
    if ($null -eq $mean -or $null -eq $baseline) { return "-" }
    "{0:+0.0;-0.0;0.0}%" -f (($mean / $baseline - 1) * 100)
}

$results = @{}
for ($round = 1; $round -le $Rounds; $round++) {
    foreach ($path in $paths.Keys) {
        if ($only.Count -gt 0 -and -not ($only -contains $path)) { continue }
        foreach ($impairment in $impairments.Keys) {
            foreach ($protection in $protections.Keys) {
                $key = "$path|$impairment|$protection"
                if (-not $results.ContainsKey($key)) {
                    $results[$key] = @{ warm = @(); beyond = @(); loss = @(); rejected = 0; transfers = 0; failed = 0; error = "" }
                }
                $entry = $results[$key]
                $label = "round $round/$Rounds $path / $impairment / $protection"
                $arguments = @("--log", "error", "bench", "--size", $Size, "--repeat", "$Repeat") +
                    (Split-Args $paths[$path]) + (Split-Args $impairments[$impairment]) +
                    (Split-Args $protections[$protection][1]) + (Split-Args $Extra)
                $out = & $protections[$protection][0] @arguments 2>&1 | Out-String -Width 4000
                $code = $LASTEXITCODE
                $goodput = @([regex]::Matches($out, "s: ([0-9.]+) (Gbit|Mbit)/s goodput") | ForEach-Object {
                    $value = [double]::Parse($_.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture)
                    if ($_.Groups[2].Value -eq "Mbit") { $value / 1000 } else { $value }
                })
                if ($code -ne 0 -or $goodput.Count -lt $Repeat) {
                    $entry.failed++
                    if (-not $entry.error) {
                        $line = $out -split "`n" | Where-Object { $_ -match "(?i)error|panicked" } | Select-Object -First 1
                        $entry.error = if ($line) { $line.Trim() } else { "exit code $code, $($goodput.Count) of $Repeat transfers" }
                        if ($entry.error.Length -gt 120) { $entry.error = $entry.error.Substring(0, 120) }
                    }
                    Write-Host "${label}: FAILED ($($entry.error))"
                    continue
                }
                $beyond = Get-Numbers $out "\(\+?(-?[0-9.]+)% vs source symbols\)"
                $loss = Get-Numbers $out "observed loss ([0-9.]+)%"
                $entry.warm += $goodput[1..($goodput.Count - 1)]
                if ($beyond.Count -gt 1) { $entry.beyond += $beyond[1..($beyond.Count - 1)] }
                if ($loss.Count -gt 1) { $entry.loss += $loss[1..($loss.Count - 1)] }
                $entry.rejected += ((Get-Numbers $out "client rejected ([0-9]+) datagrams") | Measure-Object -Sum).Sum
                $entry.transfers += $goodput.Count
                Write-Host ("${label}: " + (($goodput | ForEach-Object { "{0:N2}" -f $_ }) -join " ") + " Gbit/s")
            }
        }
    }
}

# Mean warm goodput per row, for the relative columns.
$means = @{}
foreach ($key in $results.Keys) {
    $g = Get-Stats $results[$key].warm
    if ($g.n -gt 0) { $means[$key] = $g.mean }
}
$full = @($protections.Keys)[0]
$clean = @($impairments.Keys)[0]
$rows = @()
$errors = @()
foreach ($path in $paths.Keys) {
    foreach ($impairment in $impairments.Keys) {
        foreach ($protection in $protections.Keys) {
            $key = "$path|$impairment|$protection"
            $entry = $results[$key]
            if (-not $entry) { continue }
            $g = Get-Stats $entry.warm
            $b = Get-Stats $entry.beyond
            $l = Get-Stats $entry.loss
            $row = [ordered]@{
                path = $path; impairment = $impairment; protection = $protection
                gbps_warm = "-"; sd = "-"; n = $g.n; vs_full = "-"; vs_clean = "-"
                beyondK = "-"; loss = "-"; "rejected/transfer" = "-"; failed = $entry.failed
            }
            if ($g.n -gt 0) {
                $row.gbps_warm = "{0:N2}" -f $g.mean
                $row.sd = "{0:N2}" -f $g.sd
                $row.vs_full = Get-Relative $g.mean $means["$path|$impairment|$full"]
                $row.vs_clean = Get-Relative $g.mean $means["$path|$clean|$protection"]
                if ($b.n -gt 0) { $row.beyondK = "{0:N2}%" -f $b.mean }
                if ($l.n -gt 0) { $row.loss = "{0:N2}%" -f $l.mean }
                $row."rejected/transfer" = "{0:N0}" -f ($entry.rejected / [math]::Max(1, $entry.transfers))
            }
            $rows += [pscustomobject]$row
            if ($entry.error) { $errors += "first error of ${key}: $($entry.error)" }
        }
    }
}
if ($rows.Count -gt 0) {
    # Named columns: without them Format-Table shows at most 10.
    $rows | Format-Table -AutoSize -Property @($rows[0].PSObject.Properties.Name) | Out-String -Width 250
}
$errors
