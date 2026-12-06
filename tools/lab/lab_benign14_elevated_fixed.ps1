# Elevated: benign-14, legitimate SSH sessions to the victim from the lab host (172.20.0.1), with ordinary
# commands and short idle periods (successful logins, not failed attempts). Lab only. Journal before start.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "benign14-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }
Remove-Item $progress -ErrorAction SilentlyContinue

$activity = "legitimate SSH sessions from the lab host to the victim: login, ordinary commands, short idle, lab only"
$start = Utc
Journal @{ scenario_id = "benign-14"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start benign-14 " + $start)
# Unique per run: a fixed name would overwrite an earlier capture that a shard may be built from.
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ("benign-14-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("benign-14-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing benign-14 capture"; exit 1 }
Assert-PktmonStopped
# Filter to traffic between the lab host and the victim SSH port only, to cut unrelated host traffic from the capture.
pktmon filter remove 2>&1 | Out-Null
pktmon filter add benign14 -i 172.20.0.10 -p 22 2>&1 | Out-String | ForEach-Object { Log ("filter: " + $_.Trim()) }

# Circular mode, 512 MB, as the other lab scripts. multi-file was rejected: pktmon reports the name with a
# %d placeholder, so Assert-PktmonOwned cannot match the expected path.
# Everything from here runs in try/finally: if any check fails after pktmon has started, the finally block
# stops only the capture whose path is this run's $etl, removes the filter and journals the run as failed.
# Without this, a failed check left pktmon capturing with no owner (06.12.2026, 12:39Z).
$completed = $false
try {
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    # Ownership check for this run: the active file must be in this folder and carry this run's stamp.
    # Assert-PktmonOwned needs the exact name, which pktmon did not keep on 06.12.2026 (suffix 1).
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("benign-14-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2
    $ok = 0
    for ($i = 1; $i -le 60; $i++) {
        ssh -i $key -o BatchMode=yes -o ConnectTimeout=5 pavel2@172.20.0.10 "uptime >/dev/null; sleep 4" 2>$null
        if ($LASTEXITCODE -eq 0) { $ok++ }
        Start-Sleep -Seconds 3
    }
    Log ("sessions ok: " + $ok)
    Start-Sleep -Seconds 2
    $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
    $stopCode = $LASTEXITCODE
    $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
    Log ("pktmon stop: " + $stopOut.Trim() + " exit " + $stopCode)
    if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this run's capture." }
    $end = Utc
    pktmon filter remove 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = "benign-14"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
               operator = "pavel"; activity = $activity; pcapng = (Split-Path $pcap -Leaf) }
    Log ("end " + $end)
    Log ("done " + (Get-Date -Format o))
    $completed = $true
} finally {
    if (-not $completed) {
        $abortEnd = Utc
        $status = (& $script:PktmonSessionExe status 2>&1 | Out-String)
        $active = Get-PktmonSessionEtlPath $status
        Log ("abort: active path " + $active)
        # pktmon may add a suffix to the name (seen 06.12.2026: ...Z1.etl), so match on this run's stamp, in this folder.
        if ($active -and ([IO.Path]::GetDirectoryName($active) -eq $dir) -and
            ([IO.Path]::GetFileName($active) -like ("benign-14-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "benign-14"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
}
