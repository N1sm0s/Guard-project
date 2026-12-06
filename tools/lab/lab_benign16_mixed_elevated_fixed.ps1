# Elevated: benign-16, independent lab background set. One capture, three protocols with their own parameters:
#  - UDP request/response (DNS-like) from the attacker VM 172.20.0.5 to 172.20.0.10:5300, 1260 s client run (concurrent)
#  - HTTP GET from the lab host 172.20.0.1 to 172.20.0.10:8080, 400 requests, 1.4 s spacing (phase 1)
#  - SSH logins from the lab host to pavel2@172.20.0.10, 400 logins, 1.5 s spacing, no sleep inside the session (phase 2)
# Label rules cannot match ports, so HTTP and SSH are separated by their time phases (disjoint windows).
# Lab only. Same safety pattern as benign-14/15: run stamp, preflight, port filters, try/finally, clean-stop check.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "benign16-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }
# Hard limit per SSH login: ConnectTimeout does not stop a session that connects and then hangs (06.12.2026: one login
# hung for 5+ minutes and stopped the phase). The process is killed after 15 s and the loop continues.
function Invoke-SshLoginTimed {
    $outFile = Join-Path $env:TEMP "benign16-ssh-out.txt"
    $errFile = Join-Path $env:TEMP "benign16-ssh-err.txt"
    $p = Start-Process -FilePath "ssh.exe" -ArgumentList @('-i', $key, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', 'pavel2@172.20.0.10', 'hostname') -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    if ($p.WaitForExit(15000)) { $p.Refresh(); return [int]$p.ExitCode }
    try { $p.Kill() } catch { }
    Log ("ssh timeout: killed after 15 s at " + (Utc))
    return -1
}
Remove-Item $progress -ErrorAction SilentlyContinue

$activity = "independent lab background: UDP request/response (DNS-like) from attacker VM, HTTP GET phase and SSH login phase from lab host, lab only"
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ("benign-16-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("benign-16-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing benign-16 capture"; exit 1 }
# Full console transcript: any error or prompt stays on disk even if the window is closed (06.12.2026 run ended without a visible error).
Start-Transcript -Path (Join-Path $dir ("benign-16-transcript-" + $runStamp + ".txt")) -Force | Out-Null

# Preflight: web server answers, SSH key works, responder runs (copied first; /tmp is cleared on victim restart).
$pre = (& curl.exe -s -o NUL -w "%{http_code}" --max-time 5 "http://172.20.0.10:8080/index.html" | Out-String).Trim()
$sshOk = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "echo ok" 2>$null | Out-String).Trim()
Log ("preflight http " + $pre + " ssh " + $sshOk)
if ($pre -ne "200" -or $sshOk -ne "ok") { Log "abort: preflight failed, no capture started"; exit 1 }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_responder.py") pavel2@172.20.0.10:/tmp/udp_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_request_client.py") pavel@172.20.0.5:/tmp/udp_request_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "nohup python3 /tmp/udp_responder.py >/tmp/udp_responder.log 2>&1 & sleep 2; ss -lun | grep -q ':5300 ' && echo responder_ok_listening_5300 || echo NOT_listening_5300" 2>&1 | Out-String | ForEach-Object { Log ("responder: " + $_.Trim()) }
Start-Sleep -Seconds 2

$start = Utc
Journal @{ scenario_id = "benign-16"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start benign-16 " + $start)

pktmon filter remove 2>&1 | Out-Null
pktmon filter add benign16-udp -i 172.20.0.10 -p 5300 2>&1 | Out-String | ForEach-Object { Log ("filter udp: " + $_.Trim()) }
pktmon filter add benign16-http -i 172.20.0.10 -p 8080 2>&1 | Out-String | ForEach-Object { Log ("filter http: " + $_.Trim()) }
pktmon filter add benign16-ssh -i 172.20.0.10 -p 22 2>&1 | Out-String | ForEach-Object { Log ("filter ssh: " + $_.Trim()) }

$completed = $false
$phases = @{}
try {
    Assert-PktmonStopped
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("benign-16-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2

    # UDP runs concurrently in the background on the attacker VM.
    $udpJob = Start-Job -ScriptBlock { param($k) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 "python3 /tmp/udp_request_client.py 1260" 2>&1 | Out-String } -ArgumentList $key
    $phases.udp_start = Utc

    # Phase 1: HTTP.
    $phases.http_start = Utc
    $files = @("index.html", "small.bin", "medium.bin")
    $httpOk = 0
    for ($i = 1; $i -le 400; $i++) {
        $code = (& curl.exe -s -o NUL -w "%{http_code}" --max-time 10 ("http://172.20.0.10:8080/" + ($files | Get-Random)) | Out-String).Trim()
        if ($code -eq "200") { $httpOk++ }
        if ($i % 50 -eq 0) { Log ("http progress " + $i + " ok " + $httpOk + " at " + (Utc)) }
        Start-Sleep -Milliseconds 1400
    }
    $phases.http_end = Utc
    Log ("http requests ok: " + $httpOk)

    # Phase 2: SSH logins (no sleep inside the session).
    $phases.ssh_start = Utc
    $sshLogins = 0
    for ($i = 1; $i -le 400; $i++) {
        $sshRc = Invoke-SshLoginTimed
        if ($sshRc -eq 0) { $sshLogins++ }
        if ($i % 50 -eq 0) { Log ("ssh progress " + $i + " ok " + $sshLogins + " at " + (Utc)) }
        Start-Sleep -Milliseconds 1500
    }
    $phases.ssh_end = Utc
    Log ("ssh logins ok: " + $sshLogins)

    if (Wait-Job $udpJob -Timeout 600) { $udpRun = [string](Receive-Job $udpJob) } else { Stop-Job $udpJob; $udpRun = "TIMEOUT: UDP client did not return" }
    Remove-Job $udpJob -Force -ErrorAction SilentlyContinue
    $phases.udp_end = Utc
    Log ("udp run: " + $udpRun.Trim())

    Start-Sleep -Seconds 2
    $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
    $stopCode = $LASTEXITCODE
    $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
    Log ("pktmon stop: " + $stopOut.Trim() + " exit " + $stopCode)
    if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this run's capture." }
    $end = Utc
    pktmon filter remove 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = "benign-16"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
               operator = "pavel"; activity = $activity; pcapng = (Split-Path $pcap -Leaf);
               phases = $phases; http_ok = $httpOk; ssh_ok = $sshLogins }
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
            ([IO.Path]::GetFileName($active) -like ("benign-16-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "benign-16"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; phases = $phases;
                   note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
    Stop-Transcript | Out-Null
}
