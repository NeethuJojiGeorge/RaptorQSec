<#
.SYNOPSIS
    Benchmarks transfers from a remote server (started with scripts\remote-server.ps1 or
    scripts/remote-server.sh): runs `transport get random:<seed>:<size> --repeat N` per scenario
    and variant, interleaved round by round, and prints warm goodput, symbols received beyond
    K, total overhead and observed loss.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\remote-bench.ps1 -Server 192.168.1.10
    powershell ... -File scripts\remote-bench.ps1 -Server server.lan -Size 64M -Scenarios "real=;loss2=--loss 0.02"
    # Cost of the protection (server started with -Crypto [-NormalExe ...]):
    powershell ... -File scripts\remote-bench.ps1 -Server 192.168.1.10 -Crypto [-Normal]

.NOTES
    Needs ca.pem, client.pem and client.key from the server in -CertDir. -Server must be a name
    or address in the server certificate (else pass -ServerName).

    Scenarios are "name=flags" separated by ";": flags are added to `get`, typically netem
    flags that emulate impairments on top of the real path (e.g. "--delay 25ms --loss 0.02");
    the default "real=" uses the path as it is.

    Each session fetches -Repeat times; the first transfer includes the rate controller's
    startup and is reported separately ("cold"). Pick -Size so a transfer takes a few seconds
    on the path (e.g. 256M at 1 Gbit/s, 32M at 100 Mbit/s). Duration: about
    Rounds x scenarios x variants x Repeat x (transfer time + 1 s).

    -Crypto runs the variants of remote-server -Crypto (ports Port+0/2/4/6, -Normal adds Port+8)
    with the insecure-bench build (-InsecureExe), passing --insecure-no-aead where the server
    has the AEAD off. -Extra is passed to every `get` (e.g. "--max-udp-payload 1200" on paths
    with a smaller MTU, such as VPNs).
#>
param(
    [string]$Server = "",
    [int]$Port = 4433,
    # Default: certs\ in the repository.
    [string]$CertDir = "",
    [string]$ServerName = "",
    [string]$Size = "256M",
    [int]$Repeat = 3,
    [int]$Rounds = 3,
    [string]$Scenarios = "real=",
    [switch]$Crypto,
    [switch]$Normal,
    # Defaults: target\release\transport.exe and target\insecure\release\transport.exe.
    [string]$Exe = "",
    [string]$InsecureExe = "",
    [string]$Extra = ""
)
# No $ErrorActionPreference = "Stop": Windows PowerShell 5.1 would abort on the first stderr
# line of a failed transfer instead of reporting it.

# Defaults are resolved here: $PSScriptRoot can be empty in parameter defaults.
if (-not $Server) { throw "-Server is required (the server's name or address)" }
$root = Join-Path $PSScriptRoot ".."
if (-not $CertDir) { $CertDir = Join-Path $root "certs" }
if (-not $Exe) { $Exe = Join-Path $root "target\release\transport.exe" }
if (-not $InsecureExe) { $InsecureExe = Join-Path $root "target\insecure\release\transport.exe" }

foreach ($file in "ca.pem", "client.pem", "client.key") {
    if (-not (Test-Path (Join-Path $CertDir $file))) {
        throw "missing $(Join-Path $CertDir $file): copy ca.pem, client.pem and client.key from the server's cert directory"
    }
}
$ca = (Resolve-Path (Join-Path $CertDir "ca.pem")).Path
$cert = (Resolve-Path (Join-Path $CertDir "client.pem")).Path
$key = (Resolve-Path (Join-Path $CertDir "client.key")).Path

# Variants: name, binary, QUIC port, client flags.
$variants = @()
if ($Crypto) {
    if (-not (Test-Path $InsecureExe)) { throw "no insecure-bench build at $InsecureExe (cargo build --release -p transport --features insecure-bench --target-dir target\insecure)" }
    $variants += , @("aead+perm", $InsecureExe, $Port, "")
    $variants += , @("aead only", $InsecureExe, ($Port + 2), "")
    $variants += , @("perm only", $InsecureExe, ($Port + 4), "--insecure-no-aead")
    $variants += , @("none", $InsecureExe, ($Port + 6), "--insecure-no-aead")
    if ($Normal) { $variants += , @("normal build", $Exe, ($Port + 8), "") }
}
else {
    $variants += , @("default", $Exe, $Port, "")
}
foreach ($variant in $variants) {
    if (-not (Test-Path $variant[1])) { throw "no transport binary at $($variant[1]) (cargo build --release -p transport)" }
}

$scenarioList = [ordered]@{}
foreach ($entry in ($Scenarios -split ";" | Where-Object { $_.Trim() })) {
    $name, $flags = $entry -split "=", 2
    $scenarioList[$name.Trim()] = "$flags"
}

function Split-Args([string]$text) { @($text -split " " | Where-Object { $_ }) }
function Get-Values([string]$text, [string]$pattern) {
    @([regex]::Matches($text, $pattern) | ForEach-Object { [double]$_.Groups[1].Value })
}

$results = @{}
for ($round = 1; $round -le $Rounds; $round++) {
    foreach ($scenario in $scenarioList.Keys) {
        foreach ($variant in $variants) {
            $vname, $binary, $quicPort, $flags = $variant
            $target = if ($Server.Contains(":") -and -not $Server.StartsWith("[")) { "[$Server]:$quicPort" } else { "${Server}:$quicPort" }
            $arguments = @("--log", "error", "get", "random:${round}:$Size", "--repeat", "$Repeat",
                "--server", $target, "--ca", $ca, "--cert", $cert, "--key", $key)
            if ($ServerName) { $arguments += @("--server-name", $ServerName) }
            $arguments += (Split-Args $flags) + (Split-Args $scenarioList[$scenario]) + (Split-Args $Extra)
            $out = & $binary @arguments 2>&1 | Out-String -Width 4000
            $goodput = @([regex]::Matches($out, "s: ([0-9.]+) (Gbit|Mbit|kbit)/s goodput") | ForEach-Object {
                $value = [double]$_.Groups[1].Value
                switch ($_.Groups[2].Value) { "Gbit" { $value * 1000 } "Mbit" { $value } "kbit" { $value / 1000 } }
            })
            if ($LASTEXITCODE -ne 0 -or $goodput.Count -eq 0) {
                Write-Host "round $round $scenario / $vname FAILED:`n$out"
                continue
            }
            $rtt = [regex]::Match($out, "handshake RTT (\S+ \S+)").Groups[1].Value
            Write-Host ("round {0}/{1} {2} / {3}: {4} Mbit/s (handshake RTT {5})" -f $round, $Rounds, $scenario, $vname,
                (($goodput | ForEach-Object { $_.ToString("0") }) -join " "), $rtt)
            $resultKey = "$scenario|$vname"
            if (-not $results.ContainsKey($resultKey)) { $results[$resultKey] = @{ cold = @(); warm = @(); beyond = @(); overhead = @(); loss = @() } }
            $result = $results[$resultKey]
            $result.cold += $goodput[0]
            if ($goodput.Count -gt 1) { $result.warm += $goodput[1..($goodput.Count - 1)] }
            $result.beyond += Get-Values $out "\(([+-][0-9.]+)% vs source symbols\)"
            $result.overhead += Get-Values $out "overhead ([0-9.]+)%"
            $result.loss += Get-Values $out "observed loss ([0-9.]+)%"
        }
    }
}

function Get-Mean($values) { if ($values.Count) { ($values | Measure-Object -Average).Average } else { [double]::NaN } }
$rows = @()
foreach ($scenario in $scenarioList.Keys) {
    $baseline = $null
    foreach ($variant in $variants) {
        $x = $results["$scenario|$($variant[0])"]
        if (-not $x) { continue }
        $warm = if ($x.warm.Count) { $x.warm } else { $x.cold }
        $mean = Get-Mean $warm
        $sd = [math]::Sqrt((($warm | ForEach-Object { ($_ - $mean) * ($_ - $mean) }) | Measure-Object -Sum).Sum / [math]::Max(1, $warm.Count - 1))
        if ($null -eq $baseline) { $baseline = $mean }
        $rows += [pscustomobject]@{
            scenario   = $scenario
            variant    = $variant[0]
            mbps_warm  = [math]::Round($mean, 0)
            sd         = [math]::Round($sd, 0)
            n          = $warm.Count
            mbps_cold  = [math]::Round((Get-Mean $x.cold), 0)
            beyondK    = "{0:0.00}%" -f (Get-Mean $x.beyond)
            overhead   = "{0:0.00}%" -f (Get-Mean $x.overhead)
            loss       = "{0:0.00}%" -f (Get-Mean $x.loss)
            vs_first   = "{0:+0.0;-0.0;0.0}%" -f (($mean / $baseline - 1) * 100)
        }
    }
}
$rows | Format-Table -AutoSize | Out-String -Width 200
