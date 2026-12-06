# v2 (registered after the failed run): responder started with nohup and checked by listener (ss), not by self-matching pgrep.
# Elevated: held-out UDP background set (pre-registered design lab-udp-heldout-background-20261206).
# UDP request/response from the attacker VM 172.20.0.5 to 172.20.0.10:5400, 400 exchanges, one every 3 s (about 20 min).
# Lab only. Same safety pattern as benign-16: run stamp, preflight, port filter, try/finally, clean-stop check.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "udp-heldout-v2-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }
Remove-Item $progress -ErrorAction SilentlyContinue

$activity = "held-out UDP background: request/response to 172.20.0.10:5400, 400 exchanges, varied sizes, attacker VM 172.20.0.5, lab only"
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ("udp-heldout-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("udp-heldout-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing udp-heldout capture"; exit 1 }
Start-Transcript -Path (Join-Path $dir ("udp-heldout-transcript-" + $runStamp + ".txt")) -Force | Out-Null

# Preflight: SSH to both VMs works; the held-out port is free before the responder starts.
$sshVictim = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "echo ok" 2>$null | Out-String).Trim()
$sshAttacker = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel@172.20.0.5 "echo ok" 2>$null | Out-String).Trim()
Log ("preflight victim " + $sshVictim + " attacker " + $sshAttacker)
if ($sshVictim -ne "ok" -or $sshAttacker -ne "ok") { Log "abort: preflight failed, no capture started"; Stop-Transcript | Out-Null; exit 1 }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_heldout_responder.py") pavel2@172.20.0.10:/tmp/udp_heldout_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_heldout_client.py") pavel@172.20.0.5:/tmp/udp_heldout_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "nohup python3 /tmp/udp_heldout_responder.py >/tmp/udp_heldout_responder.log 2>&1 & sleep 2; ss -lun | grep -q ':5400 ' && echo listening_5400 || echo NOT_listening_5400" 2>&1 | Out-String | ForEach-Object { Log ("responder: " + $_.Trim()) }
Start-Sleep -Seconds 2
$listen = (Get-Content -LiteralPath $progress -Tail 1 -Encoding utf8)
if ($listen -notmatch 'listening_5400') { Log "abort: responder not listening on 5400, no capture started"; Stop-Transcript | Out-Null; exit 1 }

$start = Utc
Journal @{ scenario_id = "udp-heldout"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start udp-heldout " + $start)

pktmon filter remove 2>&1 | Out-Null
pktmon filter add udpheld5400 -i 172.20.0.10 -p 5400 2>&1 | Out-String | ForEach-Object { Log ("filter: " + $_.Trim()) }

$completed = $false
$phases = @{}
try {
    Assert-PktmonStopped
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("udp-heldout-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2

    $phases.client_start = Utc
    $udpJob = Start-Job -ScriptBlock { param($k) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 "python3 /tmp/udp_heldout_client.py" 2>&1 | Out-String } -ArgumentList $key
    if (Wait-Job $udpJob -Timeout 1800) { $udpRun = [string](Receive-Job $udpJob) } else { Stop-Job $udpJob; $udpRun = "TIMEOUT: client did not return" }
    Remove-Job $udpJob -Force -ErrorAction SilentlyContinue
    $phases.client_end = Utc
    Log ("client run: " + $udpRun.Trim())

    Start-Sleep -Seconds 2
    $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
    $stopCode = $LASTEXITCODE
    $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
    Log ("pktmon stop: " + $stopOut.Trim() + " exit " + $stopCode)
    if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this run's capture." }
    $end = Utc
    pktmon filter remove 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = "udp-heldout"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
               operator = "pavel"; activity = $activity; pcapng = (Split-Path $pcap -Leaf); phases = $phases; client = $udpRun.Trim() }
    Log ("end " + $end)
    Log ("done " + (Get-Date -Format o))
    $completed = $true
} finally {
    if (-not $completed) {
        $abortEnd = Utc
        $status = (& $script:PktmonSessionExe status 2>&1 | Out-String)
        $active = Get-PktmonSessionEtlPath $status
        Log ("abort: active path " + $active)
        Log ("abort reason: " + $Error[0])
        if ($active -and ([IO.Path]::GetDirectoryName($active) -eq $dir) -and
            ([IO.Path]::GetFileName($active) -like ("udp-heldout-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "udp-heldout"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; phases = $phases;
                   note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
    Stop-Transcript | Out-Null
}
