<#
.SYNOPSIS
    Runs `transport bench` with the rate-controller, sender and emulator debug logs and prints,
    per transfer, where the packets went and how the rate controller and the client's delivery
    thread behaved. For finding out why a scenario loses more than its configured loss
    (receive-buffer drops), or why some transfers are slow.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\trace-bench.ps1 -Bench "--delay 25ms --jitter 5ms --loss 0.02"
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\trace-bench.ps1 -Runs 3 -Trace -Bench "--delay 25ms --jitter 5ms --loss 0.02 --no-reorder"
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\trace-bench.ps1 -Exe target\insecure\release\transport.exe -Bench "--delay 25ms --insecure-no-aead --insecure-no-permutation"

.NOTES
    -Bench goes to `bench`. Columns: goodput; loss (observed) and rxbuf (emulated
    receive-buffer drops) in percent of the packets the server sent; paced and idle (ms the
    sender waited for the pacer / had nothing to send); busy_max (the highest share of wall
    time, per 200 ms, the client's delivery thread was busy) and sched (the emulator's
    schedule's part of it then); late (episodes in which the client's delivery thread
    delivered datagrams 20 ms or more after their arrival, and the longest delay); stalls (it
    picked up datagrams 20 ms or more after their arrival, and the longest); resets
    (standing-queue resets) and caps (overflow ceilings) of the rate controller. -Trace adds
    the controller state every 200 ms (with the episodes and the highest load since the
    previous line) and its events, in ms since the run started. -Save DIR keeps the full logs.
    Prints wall time only (the Linux twin also prints CPU time).
#>
param(
    [int]$Runs = 1,
    [int]$Repeat = 4,
    [string]$Size = "256M",
    [switch]$Trace,
    [string]$Save = "",
    # Arguments passed to `bench`.
    [string]$Bench = "",
    [string]$Exe = ""
)
if (-not $Exe) { $Exe = Join-Path $PSScriptRoot "..\target\release\transport.exe" }
if (-not (Test-Path $Exe)) { Write-Host "no transport binary at $Exe (cargo build --release -p transport)"; exit 1 }
if ($Save) { New-Item -ItemType Directory -Force -Path $Save | Out-Null }
$log = "error,transport::rate=debug,transport::server::sender=debug,transport::netem=debug"
$benchArgs = @($Bench -split " " | Where-Object { $_ })

function Get-Field([string]$line, [string]$key) {
    $m = [regex]::Match($line, " $key=(\S+)")
    if ($m.Success) { $m.Groups[1].Value } else { "-" }
}

$rows = @()
for ($run = 1; $run -le $Runs; $run++) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $arguments = @("--log", $log, "bench", "--size", $Size, "--repeat", "$Repeat") + $benchArgs
    $out = & $Exe @arguments 2>&1 | ForEach-Object { $_.ToString() }
    $wall = $watch.Elapsed.TotalSeconds
    if ($Save) { $out | Set-Content (Join-Path $Save "run-$run.log") }
    if ($LASTEXITCODE -ne 0) { Write-Host "run $run FAILED:"; $out | ForEach-Object { Write-Host $_ }; continue }
    if ($Trace) { Write-Host "--- run $run" }

    $start = $null; $now = 0.0; $transfer = 0
    $window = @{ late = 0; lateMax = 0.0; stalls = 0; stallMax = 0.0; busy = 0; sched = 0 }
    $current = $null
    $clear = {
        @{ late = 0; lateMax = 0.0; stalls = 0; stallMax = 0.0; resets = 0; caps = 0; paced = "-"; idle = "-"
           gbps = -1.0; loss = "-"; sent = 0; drops = $null; busy = 0; sched = 0 }
    }
    $current = & $clear
    $stamp = {
        param([string]$line)
        $m = [regex]::Match($line, "^\d{4}-\d\d-\d\dT(\d\d):(\d\d):([\d.]+)Z ")
        if ($m.Success) {
            $t = [int]$m.Groups[1].Value * 3600 + [int]$m.Groups[2].Value * 60 +
                [double]::Parse($m.Groups[3].Value, [Globalization.CultureInfo]::InvariantCulture)
            if ($null -eq $script:start) { $script:start = $t }
            $script:now = ($t - $script:start) * 1000
        }
        "{0,6:0}" -f $script:now
    }
    $flush = {
        $c = $script:current
        if ($c.gbps -lt 0) { return }
        $rx = "-"
        if ($null -ne $c.drops) { $rx = $(if ($c.sent -gt 0) { $c.drops * 100.0 / $c.sent } else { 0.0 }).ToString("0.00") }
        $script:rows += [pscustomobject]@{
            run = $run; transfer = $script:transfer; gbps = $c.gbps.ToString("0.00"); loss = $c.loss; rxbuf = $rx
            paced_ms = $c.paced; idle_ms = $c.idle; busy_max = $c.busy; sched = $c.sched
            late = $c.late; late_max_ms = $c.lateMax.ToString("0")
            stalls = $c.stalls; stall_max_ms = $c.stallMax.ToString("0"); resets = $c.resets; caps = $c.caps
        }
        if ($Trace) {
            Write-Host ("{0,6:0}  == transfer {1}: {2:0.00} Gbit/s, loss {3}%, rxbuf {4}%, paced {5} ms, idle {6} ms" -f $script:now, $script:transfer, $c.gbps, $c.loss, $rx, $c.paced, $c.idle)
        }
        $script:current = & $clear
    }

    foreach ($line in $out) {
        if ($line -match " DEBUG transport::netem: delay line delivered items late") {
            $null = & $stamp $line
            $m = [double]::Parse((Get-Field $line "max_lateness_ms"), [Globalization.CultureInfo]::InvariantCulture)
            $current.late++; $current.lateMax = [math]::Max($current.lateMax, $m)
            $window.late++; $window.lateMax = [math]::Max($window.lateMax, $m)
        } elseif ($line -match " DEBUG transport::netem: delay line picked up items") {
            $null = & $stamp $line
            $m = [double]::Parse((Get-Field $line "oldest_ms"), [Globalization.CultureInfo]::InvariantCulture)
            $current.stalls++; $current.stallMax = [math]::Max($current.stallMax, $m)
            $window.stalls++; $window.stallMax = [math]::Max($window.stallMax, $m)
        } elseif ($line -match " DEBUG transport::netem: delivery thread load") {
            $null = & $stamp $line
            $busy = [int](Get-Field $line "busy_pct"); $sched = [int](Get-Field $line "schedule_pct")
            if ($busy -gt $current.busy) { $current.busy = $busy; $current.sched = $sched }
            if ($busy -gt $window.busy) { $window.busy = $busy; $window.sched = $sched }
        } elseif ($line -match " DEBUG transport::rate: rate controller ") {
            $t = & $stamp $line
            if ($Trace) {
                $text = "{0}  {1,-14} rate {2,5} bw {3,5} deliv {4,5} q {5,4} rnd {6} est {7} ceil {8,5} ph {9} sl {10,-5} app {11,-5} drain {12,-5}" -f $t,
                    (Get-Field $line "mode"), (Get-Field $line "rate_mbps"), (Get-Field $line "bandwidth_mbps"),
                    (Get-Field $line "delivered_mbps"), (Get-Field $line "queue_ms"), (Get-Field $line "random_loss"),
                    (Get-Field $line "loss_estimate"), (Get-Field $line "ceiling_mbps"), (Get-Field $line "phase"),
                    (Get-Field $line "sender_limited"), (Get-Field $line "app_limited"), (Get-Field $line "draining")
                if ($window.busy -gt 0) { $text += "  busy {0}% (sched {1}%)" -f $window.busy, $window.sched }
                if ($window.late -gt 0) { $text += "  late {0} (max {1:0} ms)" -f $window.late, $window.lateMax }
                if ($window.stalls -gt 0) { $text += "  stalls {0} (max {1:0} ms)" -f $window.stalls, $window.stallMax }
                Write-Host $text
            }
            $window = @{ late = 0; lateMax = 0.0; stalls = 0; stallMax = 0.0; busy = 0; sched = 0 }
        } elseif ($line -match " DEBUG transport::rate: (startup ended.*|standing queue.*|loss above the random floor.*)$") {
            $what = $Matches[1]
            $t = & $stamp $line
            if ($what.StartsWith("standing queue")) { $current.resets++ }
            if ($what.StartsWith("loss above")) { $current.caps++ }
            if ($Trace) { Write-Host "$t  >> $what" }
        } elseif ($line -match "transfer sender statistics") {
            $null = & $stamp $line
            $current.paced = Get-Field $line "paced_ms"; $current.idle = Get-Field $line "idle_ms"
        } elseif ($line -match "s: ([0-9.]+) ([kMGT]?bit)/s goodput") {
            & $flush
            $value = [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
            switch -regex ($Matches[2]) { "^T" { $value *= 1000 } "^M" { $value /= 1e3 } "^k" { $value /= 1e6 } "^bit" { $value /= 1e9 } }
            $current.gbps = $value; $transfer++
        } elseif ($line -match " sent by server ") {
            if ($line -match "(\d+) sent by server") { $current.sent = [long]$Matches[1] }
            if ($line -match "observed loss ([0-9.]+)%") { $current.loss = $Matches[1] }
        } elseif ($line -match "^\s*emulator: downlink") {
            $downlink = ($line -split ";")[0]
            $current.drops = 0
            if ($downlink -match "(\d+) receive-buffer drops") { $current.drops = [long]$Matches[1] }
            & $flush
        }
    }
    & $flush
    Write-Host ("run {0}: wall {1:0.000} s" -f $run, $wall)
}
# Explicit columns: without them Format-Table shows only the first 10.
$rows | Format-Table -AutoSize -Property run, transfer, gbps, loss, rxbuf, paced_ms, idle_ms, busy_max,
    sched, late, late_max_ms, stalls, stall_max_ms, resets, caps | Out-String -Width 200
