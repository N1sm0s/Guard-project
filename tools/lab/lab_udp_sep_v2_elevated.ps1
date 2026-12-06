# Elevated: port-vs-reply-size separation (pre-registered: lab-udp-port-size-separation-20261206).
# Arm A: UDP request/response to 172.20.0.10:5300 with varied replies (64-1200 bytes), 300 exchanges.
# Arm B: UDP request/response to 172.20.0.10:5400 with fixed 32-byte replies, 300 exchanges.
# Arms run one after the other from the attacker VM 172.20.0.5, one exchange every 3 s (about 30 min total).
# Lab only. Same safety pattern as v2: listener checks before capture, port filters, try/finally abort,
# and the stop check also fails on pktmon's not-running text (lesson from held-out run 1).
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "udp-sep-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }
Remove-Item $progress -ErrorAction SilentlyContinue

$activity = "port vs reply-size separation: UDP request/response to 172.20.0.10 ports 5300 (varied replies, arm A) and 5400 (fixed 32-byte replies, arm B), 300 exchanges each, attacker VM 172.20.0.5, lab only"
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ("udp-sep-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("udp-sep-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing udp-sep capture"; exit 1 }
Start-Transcript -Path (Join-Path $dir ("udp-sep-transcript-" + $runStamp + ".txt")) -Force | Out-Null

# Preflight: SSH to both VMs works; neither port is already in use before this run starts.
$sshVictim = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "echo ok" 2>$null | Out-String).Trim()
$sshAttacker = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel@172.20.0.5 "echo ok" 2>$null | Out-String).Trim()
Log ("preflight victim " + $sshVictim + " attacker " + $sshAttacker)
if ($sshVictim -ne "ok" -or $sshAttacker -ne "ok") { Log "abort: preflight failed, no capture started"; Stop-Transcript | Out-Null; exit 1 }
$busy = (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "ss -lun | grep -E ':(5300|5400) ' || echo ports_free" 2>$null | Out-String).Trim()
Log ("ports before start: " + $busy)
if ($busy -ne "ports_free") { Log "abort: 5300 or 5400 already in use on the victim, no capture started"; Stop-Transcript | Out-Null; exit 1 }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_sep_responder.py") pavel2@172.20.0.10:/tmp/udp_sep_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_sep_client.py") pavel@172.20.0.5:/tmp/udp_sep_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "nohup python3 /tmp/udp_sep_responder.py >/tmp/udp_sep_responder.log 2>&1 & sleep 2; ss -lun | grep -q ':5300 ' && ss -lun | grep -q ':5400 ' && echo listening_5300_5400 || echo NOT_listening_both" 2>&1 | Out-String | ForEach-Object { Log ("responder: " + $_.Trim()) }
$listen = (Get-Content -LiteralPath $progress -Tail 1 -Encoding utf8)
if ($listen -notmatch 'listening_5300_5400') { Log "abort: responder not listening on both ports, no capture started"; Stop-Transcript | Out-Null; exit 1 }

$start = Utc
Journal @{ scenario_id = "udp-sep"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start udp-sep " + $start)

pktmon filter remove 2>&1 | Out-Null
pktmon filter add udpsep5300 -i 172.20.0.10 -p 5300 2>&1 | Out-String | ForEach-Object { Log ("filter A: " + $_.Trim()) }
pktmon filter add udpsep5400 -i 172.20.0.10 -p 5400 2>&1 | Out-String | ForEach-Object { Log ("filter B: " + $_.Trim()) }

$completed = $false
$phases = @{}
try {
    Assert-PktmonStopped
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("udp-sep-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2

    $phases.client_start = Utc
    $udpJob = Start-Job -ScriptBlock { param($k) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 "python3 /tmp/udp_sep_client.py" 2>&1 | Out-String } -ArgumentList $key
    if (Wait-Job $udpJob -Timeout 2400) { $udpRun = [string](Receive-Job $udpJob) } else { Stop-Job $udpJob; $udpRun = "TIMEOUT: client did not return" }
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
    Journal @{ scenario_id = "udp-sep"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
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
            ([IO.Path]::GetFileName($active) -like ("udp-sep-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "udp-sep"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; phases = $phases;
                   note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
    # v2: stop this run's responder on the victim, whether the run completed or aborted.
    # The pattern is written with a bracket so that pkill does not match its own ssh command line.
    (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "pkill -f '[u]dp_sep_responder.py'; sleep 1; ss -lun | grep -cE ':(5300|5400) ' || true" 2>&1 | Out-String) | ForEach-Object { Log ("responder stop: " + $_.Trim()) }
    Stop-Transcript | Out-Null
}
