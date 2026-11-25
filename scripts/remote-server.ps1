<#
.SYNOPSIS
    Starts the transport server for benchmarks between two machines. Run it on the server
    machine; run scripts\remote-bench.ps1 (Windows) or scripts/remote-bench.sh (Linux) on the
    client machine. Stop it with Ctrl+C.

.EXAMPLE
    # First run: create certificates for the names/addresses clients will connect to.
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\remote-server.ps1 -Names 192.168.1.10,server.lan

    # Cost of the protection: four servers with the AEAD and the ESI permutation on/off.
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\remote-server.ps1 -Crypto -NormalExe target\release\transport.exe

.NOTES
    Certificates: without <CertDir>\server.pem, -Names is required and `transport gen-certs`
    creates a CA plus server and client certificates there. Copy ca.pem, client.pem and
    client.key to the client machine's cert directory (client.key is secret; use scp).

    Ports (UDP, open them in the firewall): QUIC on -Port, data channel on -Port + 1. With
    -Crypto, one server per protection variant (insecure-bench build, -Exe):
        Port + 0  AEAD and permutation        Port + 4  permutation only (no AEAD)
        Port + 2  AEAD only (no permutation)  Port + 6  neither
        Port + 8  normal build (-NormalExe, optional)
    each with its data port one above. remote-bench -Crypto uses the same layout. Their logs go
    to -LogDir.

    -Extra is passed to every server (e.g. "--max-rate 1G" or "--fixed-rate --max-rate 900M").

    Ctrl+C or -StopAfter stops all servers. If the script itself is killed (closing the window,
    Stop-Process), its servers keep running: Get-Process transport | Stop-Process.
#>
param(
    # DNS names / IP addresses of this machine as clients will use them (new certificates only).
    [string[]]$Names = @(),
    # Default: certs\ in the repository.
    [string]$CertDir = "",
    [string]$Bind = "0.0.0.0",
    [int]$Port = 4433,
    [switch]$Crypto,
    [string]$NormalExe = "",
    # Default: target\release\transport.exe, with -Crypto the insecure-bench build.
    [string]$Exe = "",
    [string]$Extra = "",
    # Default: server-logs\ in the repository.
    [string]$LogDir = "",
    # Stop after this many seconds (0: run until Ctrl+C), e.g. for servers started over SSH.
    [int]$StopAfter = 0
)
$ErrorActionPreference = "Stop"

# With `powershell -File`, "-Names a,b" arrives as one string.
$Names = @($Names | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

# Defaults are resolved here: $PSScriptRoot can be empty in parameter defaults.
$root = Join-Path $PSScriptRoot ".."
if (-not $CertDir) { $CertDir = Join-Path $root "certs" }
if (-not $LogDir) { $LogDir = Join-Path $root "server-logs" }
if (-not $Exe) {
    $Exe = if ($Crypto) { Join-Path $root "target\insecure\release\transport.exe" }
           else { Join-Path $root "target\release\transport.exe" }
}
if (-not (Test-Path $Exe)) {
    if ($Crypto) { throw "no insecure-bench build at $Exe (cargo build --release -p transport --features insecure-bench --target-dir target\insecure)" }
    throw "no transport binary at $Exe (cargo build --release -p transport)"
}
if ($NormalExe -and -not (Test-Path $NormalExe)) { throw "no transport binary at $NormalExe" }

# Certificates.
$serverCert = Join-Path $CertDir "server.pem"
if (-not (Test-Path $serverCert)) {
    if ($Names.Count -eq 0) {
        throw "no certificates in ${CertDir}: pass -Names with this machine's DNS names/IP addresses (as clients connect to it)"
    }
    $genArgs = @("gen-certs", "--out-dir", $CertDir) + ($Names | ForEach-Object { "--name"; $_ })
    & $Exe @genArgs
    if ($LASTEXITCODE -ne 0) { throw "gen-certs failed" }
}
elseif ($Names.Count -gt 0) {
    Write-Warning "$CertDir already has certificates; -Names ignored (delete the directory to regenerate)"
}
$certs = @{
    cert = (Resolve-Path $serverCert).Path
    key  = (Resolve-Path (Join-Path $CertDir "server.key")).Path
    ca   = (Resolve-Path (Join-Path $CertDir "ca.pem")).Path
}
Write-Host "Client files: $(Join-Path $CertDir 'ca.pem'), client.pem, client.key (client.key is secret)."
Write-Host "  e.g. scp ca.pem client.pem client.key user@client:raptorq-transport/certs/"

# Servers: name, binary, QUIC port, flags.
$instances = @()
if ($Crypto) {
    $instances += , @("AEAD and permutation", $Exe, $Port, "")
    $instances += , @("AEAD only", $Exe, ($Port + 2), "--insecure-no-permutation")
    $instances += , @("permutation only", $Exe, ($Port + 4), "--insecure-no-aead")
    $instances += , @("neither", $Exe, ($Port + 6), "--insecure-no-aead --insecure-no-permutation")
    if ($NormalExe) { $instances += , @("normal build", $NormalExe, ($Port + 8), "") }
}
else {
    $instances += , @("server", $Exe, $Port, "")
}
$lastPort = $instances[-1][2] + 1
Write-Host "Firewall: allow inbound UDP $Port-$lastPort, e.g. (as administrator)"
Write-Host "  New-NetFirewallRule -DisplayName raptorq-transport -Direction Inbound -Protocol UDP -LocalPort $Port-$lastPort -Action Allow"

function Get-ServerArgs([int]$quicPort, [string]$flags) {
    $listen = if ($Bind.Contains(":")) { "[$Bind]:$quicPort" } else { "${Bind}:$quicPort" }
    @("server", "--listen", $listen, "--data-port", ($quicPort + 1), "--cert", $certs.cert,
      "--key", $certs.key, "--client-ca", $certs.ca) +
        @($flags -split " " | Where-Object { $_ }) + @($Extra -split " " | Where-Object { $_ })
}

if ($instances.Count -eq 1 -and $StopAfter -le 0) {
    $serverArgs = Get-ServerArgs $Port ""
    Write-Host "Serving on UDP $Port (QUIC) and $($Port + 1) (data); Ctrl+C stops."
    & $Exe @serverArgs
    exit $LASTEXITCODE
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$processes = @()
try {
    foreach ($instance in $instances) {
        $name, $binary, $quicPort, $flags = $instance
        $serverArgs = Get-ServerArgs $quicPort $flags | ForEach-Object {
            if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" }
        }
        $log = Join-Path $LogDir "server-$quicPort"
        $processes += Start-Process -FilePath $binary -ArgumentList $serverArgs -NoNewWindow -PassThru `
            -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.log"
        Write-Host ("  port {0}: {1}  (log {2}.log)" -f $quicPort, $name, $log)
    }
    $until = if ($StopAfter -gt 0) { " or after $StopAfter s" } else { "" }
    Write-Host "Serving $($instances.Count) server(s); Ctrl+C stops all$until."
    $started = Get-Date
    while ($StopAfter -le 0 -or ((Get-Date) - $started).TotalSeconds -lt $StopAfter) {
        Start-Sleep -Seconds 1
        foreach ($process in $processes) {
            if ($process.HasExited) { throw "server process $($process.Id) exited; see $LogDir" }
        }
    }
    Write-Host "Stopping after $StopAfter s."
}
finally {
    foreach ($process in $processes) {
        if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
}
