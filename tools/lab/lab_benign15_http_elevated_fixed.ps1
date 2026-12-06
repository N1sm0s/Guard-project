# Elevated: benign-15, legitimate HTTP requests from the lab host (172.20.0.1) to the victim web server
# (172.20.0.10:8080, python http.server run as pavel2). Lab only. Journal before start.
# Same safety pattern as lab_benign14_elevated.ps1: run-stamped names, refuse overwrite, filter to this traffic,
# whole capture in try/finally (abort stops only this run's capture), manual stop with clean-stop check.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$progress = Join-Path $dir "benign15-run.txt"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }
Remove-Item $progress -ErrorAction SilentlyContinue

$activity = "legitimate HTTP GET requests from the lab host to the victim web server (python http.server, port 8080), random small and medium files, lab only"
$files = @("index.html", "small.bin", "medium.bin")
$start = Utc
Journal @{ scenario_id = "benign-15"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           operator = "pavel"; activity = $activity; status = "open-before-start" }
Log ("start benign-15 " + $start)
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ("benign-15-" + $runStamp + ".etl")
$pcap = Join-Path $dir ("benign-15-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite existing benign-15 capture"; exit 1 }

# Preflight: the server must answer before any capture starts.
$pre = (& curl.exe -s -o NUL -w "%{http_code}" --max-time 5 "http://172.20.0.10:8080/index.html" | Out-String).Trim()
Log ("preflight http code: " + $pre)
if ($pre -ne "200") { Log "abort: victim web server not answering"; Journal @{ scenario_id = "benign-15"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = (Utc); operator = "pavel"; activity = $activity; status = "failed"; note = "preflight: web server not answering, no capture started" }; exit 1 }

Assert-PktmonStopped
pktmon filter remove 2>&1 | Out-Null
pktmon filter add benign15 -i 172.20.0.10 -p 8080 2>&1 | Out-String | ForEach-Object { Log ("filter: " + $_.Trim()) }

$completed = $false
try {
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    # Ownership check for this run: the active file must be in this folder and carry this run's stamp.
    $startStatus = (& $script:PktmonSessionExe status 2>&1 | Out-String)
    $startActive = Get-PktmonSessionEtlPath $startStatus
    if (-not $startActive -or ([IO.Path]::GetDirectoryName($startActive) -ne $dir) -or
        -not ([IO.Path]::GetFileName($startActive) -like ("benign-15-" + $runStamp + "*.etl")) -or
        $startStatus -match $script:PktmonStoppedPattern) {
        throw ("Pktmon did not start this run's capture; active: " + $startActive)
    }
    Log ("capture file: " + $startActive)
    Start-Sleep -Seconds 2
    $ok = 0
    for ($i = 1; $i -le 60; $i++) {
        $f = $files | Get-Random
        $code = (& curl.exe -s -o NUL -w "%{http_code}" --max-time 10 "http://172.20.0.10:8080/$f" | Out-String).Trim()
        if ($code -eq "200") { $ok++ }
        Start-Sleep -Seconds 5
    }
    Log ("requests ok: " + $ok)
    Start-Sleep -Seconds 2
    $stopOut = (& $script:PktmonSessionExe stop 2>&1 | Out-String)
    $stopCode = $LASTEXITCODE
    $afterStop = Get-PktmonSessionEtlPath (& $script:PktmonSessionExe status 2>&1 | Out-String)
    Log ("pktmon stop: " + $stopOut.Trim() + " exit " + $stopCode)
    if ($stopCode -ne 0 -or $afterStop -or ($stopOut -match '(?i)не запущен|not running')) { throw "Could not verify a clean stop for this run's capture." }
    $end = Utc
    pktmon filter remove 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = "benign-15"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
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
        if ($active -and ([IO.Path]::GetDirectoryName($active) -eq $dir) -and
            ([IO.Path]::GetFileName($active) -like ("benign-15-" + $runStamp + "*.etl"))) {
            (& $script:PktmonSessionExe stop 2>&1 | Out-String) | ForEach-Object { Log ("abort pktmon stop: " + $_.Trim()) }
        }
        pktmon filter remove 2>&1 | Out-Null
        Log ("aborted " + $abortEnd)
        Journal @{ scenario_id = "benign-15"; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $abortEnd;
                   operator = "pavel"; activity = $activity; status = "failed"; note = "run aborted; capture stopped by the abort block if it was this run's" }
    }
}
