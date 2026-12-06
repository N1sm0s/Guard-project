# Elevated: DNS simulation capture (pre-registered: lab-dns-sim-20261206).
# Attacker 172.20.0.5 sends 600 DNS-format queries over UDP 5353 to 172.20.0.10 (300 ordinary names, 300 random-letter names).
# Victim responder answers NXDOMAIN. Lab subnet only.
# Safety pattern as in the UDP separation v2 capture: preflight SSH, port free before start, listener check,
# try/finally abort, stop check that also fails on pktmon's not-running text, responder stopped after the run
# (bracketed pkill pattern so it does not match its own ssh command), per-run progress file.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$progress = Join-Path $dir ("dns-sim-run-" + $runStamp + ".txt")
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }

$activity = "DNS simulation: 600 DNS-format queries over UDP 5353 from 172.20.0.5 to 172.20.0.10 (300 ordinary names, 300 random-letter names), responder answers NXDOMAIN, lab only"
$etl = Join-Path $dir ("dns-sim-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("dns-sim-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing dns-sim capture"; exit 1 }
Start-Transcript -Path (Join-Path $dir ("dns-sim-transcript-" + $runStamp + ".txt")) -Force | Out-Null

# Preflight: SSH to both VMs works; port 5353 is not already in use on the victim.
$sshVictim = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "echo ok" 2>$null | Out-String).Trim()
$sshAttacker = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel@172.20.0.5 "echo ok" 2>$null | Out-String).Trim()
Log ("preflight victim " + $sshVictim + " attacker " + $sshAttacker)
if ($sshVictim -ne "ok" -or $sshAttacker -ne "ok") { Log "abort: preflight failed, no capture started"; Stop-Transcript | Out-Null; exit 1 }
$busy = (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "ss -lun | grep -E ':5353 ' || echo ports_free" 2>$null | Out-String).Trim()
Log ("ports before start: " + $busy)
if ($busy -ne "ports_free") { Log "abort: 5353 already in use on the victim, no capture started"; Stop-Transcript | Out-Null; exit 1 }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "dns_sim_responder.py") pavel2@172.20.0.10:/tmp/dns_sim_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "dns_sim_client.py") pavel@172.20.0.5:/tmp/dns_sim_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "nohup python3 /tmp/dns_sim_responder.py >/tmp/dns_sim_responder.log 2>&1 & sleep 2; ss -lun | grep -q ':5353 ' && echo listening_5353 || echo NOT_listening_5353" 2>&1 | Out-String | ForEach-Object { Log ("responder: " + $_.Trim()) }
$listen = (Get-Content -LiteralPath $progress -Tail 1 -Encoding utf8)
if ($listen -notmatch 'listening_5353') { Log "abort: responder not listening on 5353, no capture started"; Stop-Transcript | Out-Null; exit 1 }

$start = Utc
Journal @{ scenario_id = "dns-sim"; label = "attack (lab simulation)"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start dns-sim " + $start)

pktmon filter remove 2>&1 | Out-Null
pktmon filter add dnssim5353 -i 172.20.0.10 -p 5353 2>&1 | Out-String | ForEach-Object { Log ("filter: " + $_.Trim()) }

$completed = $false
$phases = @{}
try {
    Assert-PktmonStopped
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("dns-sim-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2

    $phases.client_start = Utc
    $job = Start-Job -ScriptBlock { param($k) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 "python3 /tmp/dns_sim_client.py" 2>&1 | Out-String } -ArgumentList $key
    if (Wait-Job $job -Timeout 2400) { $clientRun = [string](Receive-Job $job) } else { Stop-Job $job; $clientRun = "TIMEOUT: client did not return" }
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    $phases.client_end = Utc
    Log ("client run: " + $clientRun.Trim())

    Start-Sleep -Seconds 2
    $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
    $stopCode = $LASTEXITCODE
    $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
    Log ("pktmon stop: " + $stopOut.Trim() + " exit " + $stopCode)
    if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this run's capture." }
    $end = Utc
    pktmon filter remove 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = "dns-sim"; label = "attack (lab simulation)"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
               operator = "pavel"; activity = $activity; pcapng = (Split-Path $pcap -Leaf); phases = $phases; client = $clientRun.Trim() }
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
            ([IO.Path]::GetFileName($active) -like ("dns-sim-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "dns-sim"; label = "attack (lab simulation)"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; phases = $phases;
                   note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
    # Stop this run's responder on the victim whether the run completed or aborted.
    # The bracketed pattern keeps pkill from matching its own ssh command line.
    (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "pkill -f '[d]ns_sim_responder.py'; sleep 1; ss -lun | grep -cE ':5353 ' || true" 2>&1 | Out-String) | ForEach-Object { Log ("responder stop: " + $_.Trim()) }
    Stop-Transcript | Out-Null
}
