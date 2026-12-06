# Elevated: UDP family captures (registered: lab-udp-families-scripts-20261206; plan: lab-udp-port-families-plan-20261206).
# One capture per family, in order F1, F2, F3, BENIGN. Attacker 172.20.0.5 sends DNS-format queries over UDP 5354 to
# 172.20.0.10. The victim responder is started per family (nxdomain for F1, F3, BENIGN; large for F2) and stopped after it.
# Lab subnet only. Synthetic names; no external hosts. Same safety pattern as the DNS simulation launcher: preflight SSH,
# port free before start, listener check, try/finally abort, stop check, responder stopped after each family, progress file.
# Run by the user in an elevated PowerShell (UAC is confirmed by the user, not by the assistant).
# Optional -Only F3 (or -Only F3,BENIGN) runs only the listed families, for re-running after an interrupted run.
param([string[]]$Only = @())
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$progress = Join-Path $dir ("udp-fam-run-" + $runStamp + ".txt")
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }

# family, responder mode, queries plan description
$families = @(
    @{ id = "F1"; mode = "nxdomain"; text = "F1 random labels, 300 queries at 2 s, NXDOMAIN" },
    @{ id = "F2"; mode = "large";    text = "F2 random labels, 300 queries at 2 s, large TXT answers" },
    @{ id = "F3"; mode = "nxdomain"; text = "F3 random labels, 120 queries at 10 s, NXDOMAIN" },
    @{ id = "BENIGN"; mode = "nxdomain"; text = "BENIGN ordinary names, 300 queries at 2 s, NXDOMAIN" }
)

Start-Transcript -Path (Join-Path $dir ("udp-fam-transcript-" + $runStamp + ".txt")) -Force | Out-Null
Log ("start udp-fam run " + $runStamp)

# Preflight: SSH to both VMs; port 5354 free on the victim; scripts copied.
$sshVictim = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "echo ok" 2>$null | Out-String).Trim()
$sshAttacker = (& ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel@172.20.0.5 "echo ok" 2>$null | Out-String).Trim()
Log ("preflight victim " + $sshVictim + " attacker " + $sshAttacker)
if ($sshVictim -ne "ok" -or $sshAttacker -ne "ok") { Log "abort: preflight failed, no capture started"; Stop-Transcript | Out-Null; exit 1 }
$busy = (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "ss -lun | grep -E ':5354 ' || echo ports_free" 2>$null | Out-String).Trim()
Log ("ports before start: " + $busy)
if ($busy -ne "ports_free") { Log "abort: 5354 already in use on the victim, no capture started"; Stop-Transcript | Out-Null; exit 1 }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_families_responder.py") pavel2@172.20.0.10:/tmp/udp_families_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_families_client.py") pavel@172.20.0.5:/tmp/udp_families_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_families_start_responder.sh") pavel2@172.20.0.10:/tmp/udp_families_start_responder.sh 2>&1 | Out-String | ForEach-Object { Log ("copy responder helper: " + $_.Trim()) }

foreach ($fam in $families) {
    $id = $fam.id
    if ($Only.Count -gt 0 -and -not ($Only -contains $id)) { continue }
    $famStamp = $runStamp + "-" + $id
    $etl = Join-Path $dir ("udp-fam-" + $famStamp + ".etl")
    $pcap = Join-Path $dir ("udp-fam-" + $famStamp + ".pcapng")
    if ((Test-Path $pcap) -or (Test-Path $etl)) { Log ("refusing to overwrite existing capture for " + $id); continue }
    $activity = "UDP family " + $fam.text + " from 172.20.0.5 to 172.20.0.10 port 5354, lab only"

    $respOut = (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 ("bash /tmp/udp_families_start_responder.sh " + $fam.mode) 2>&1 | Out-String).Trim()
    Log ("responder " + $id + " " + $fam.mode + ": " + $respOut)
    if ($respOut -notmatch '(?m)^listening_5354\s*$') { Log ("abort " + $id + ": responder not listening on 5354"); continue }

    pktmon filter remove 2>&1 | Out-Null
    pktmon filter add udpfam5354 -i 172.20.0.10 -p 5354 2>&1 | Out-String | ForEach-Object { Log ("filter: " + $_.Trim()) }
    $start = Utc
    Journal @{ scenario_id = "udp-fam-" + $id; lab_subnet = "172.20.0.0/24"; start_utc = $start; operator = "pavel"; activity = $activity; status = "open-before-start" }
    $completed = $false
    $clientRun = ""
    try {
        Assert-PktmonStopped
        pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start " + $id + ": " + $_.Trim()) }
        $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
        $startActive = Get-PktmonSessionEtlPath $startStatus
        if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
            -not ([IO.Path]::GetFileName($startActive) -like ("udp-fam-" + $famStamp + "*.etl")) -or
            $startStatus -match $script:PktmonStoppedPattern) {
            throw ("Pktmon did not start this family's capture; active: " + $startActive)
        }
        Log ("capture file " + $id + ": " + $startActive)
        Start-Sleep -Seconds 2
        $job = Start-Job -ScriptBlock { param($k, $f) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 ("python3 /tmp/udp_families_client.py " + $f) 2>&1 | Out-String } -ArgumentList $key, $id
        if (Wait-Job $job -Timeout 2400) { $clientRun = [string](Receive-Job $job) } else { Stop-Job $job; $clientRun = "TIMEOUT: client did not return" }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        Log ("client " + $id + ": " + $clientRun.Trim())
        Start-Sleep -Seconds 2
        $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
        $stopCode = $LASTEXITCODE
        $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
        Log ("pktmon stop " + $id + ": " + $stopOut.Trim() + " exit " + $stopCode)
        if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this family's capture." }
        $end = Utc
        pktmon filter remove 2>&1 | Out-Null
        pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap " + $id + ": " + $_.Trim()) }
        Journal @{ scenario_id = "udp-fam-" + $id; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end; operator = "pavel"; activity = $activity; pcapng = (Split-Path $pcap -Leaf); client = $clientRun.Trim() }
        $completed = $true
    } catch {
        Log ("abort " + $id + ": " + $_)
    } finally {
        if (-not $completed) {
            $status = (& $script:PktmonSessionExe status 2>&1 | Out-String)
            $active = Get-PktmonSessionEtlPath $status
            if ($active -and ([IO.Path]::GetDirectoryName($active) -eq $dir)) {
                (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop " + $id + ": " + $_.Trim()) }
            }
            pktmon filter remove 2>&1 | Out-Null
            Journal @{ scenario_id = "udp-fam-" + $id; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = (Utc); operator = "pavel"; activity = $activity; status = "failed" }
        }
        # Responder stopped after each family; bracketed pattern keeps pkill from matching its own ssh command.
        (& ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "pkill -f '[u]dp_families_responder.py'; sleep 1; ss -lun | grep -cE ':5354 ' || true" 2>&1 | Out-String) | ForEach-Object { Log ("responder stop " + $id + ": " + $_.Trim()) }
    }
}
Log ("done " + (Get-Date -Format o))
Stop-Transcript | Out-Null
Write-Host ""
Write-Host "Finished. Progress file: $progress"
if ($Host.Name -eq 'ConsoleHost') { [void](Read-Host "Press Enter to close this window") }
