# Elevated: 48-hour capture of this host's own traffic, reduced: 64-byte packet headers only,
# packet records only (flags 0x010), 256 MB journal per segment, 10-minute segments. Each segment is
# converted to pcapng and turned into an unlabelled v13 shard. ingest_fresh_segment.py deletes the
# pcapng after a successful ingest; a failed ingest keeps it and logs its path.
# Stop early by creating a file named STOP in outputs\lab\fresh_host. Log: outputs\lab\fresh_host\run.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$out = Join-Path $root "outputs\lab\fresh_host"
$py = Join-Path $root ".venv\Scripts\python.exe"
$log = Join-Path $out "run.log"
$inv = [System.Globalization.CultureInfo]::InvariantCulture
New-Item -ItemType Directory -Force -Path $out | Out-Null
function Log($text) { ("{0} {1}" -f (Get-Date -Format o), $text) | Out-File -FilePath $log -Append -Encoding utf8 }

# True when the application owns pktmon: the frozen build (IntegrityGuard.exe) or the source run
# (pythonw.exe / python.exe running IntegrityGuard.pyw).
function Test-AppOwnsPktmon {
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='IntegrityGuard.exe' OR Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        if ($p.Name -ieq "IntegrityGuard.exe") { return $true }
        if ($p.CommandLine -and ($p.CommandLine -match '(?i)IntegrityGuard\.pyw')) { return $true }
    }
    return $false
}

# Reads pktmon status. Denied means this shell is not elevated: capture is impossible.
# Active means some other ETL session holds pktmon.
function Get-PktmonState {
    $raw = (& pktmon status 2>&1 | Out-String)
    [pscustomobject]@{
        Code   = $LASTEXITCODE
        Text   = $raw.Trim()
        Denied = ($raw -match '(?i)denied|\u041E\u0442\u043A\u0430\u0437\u0430\u043D\u043E')
        Active = ($raw -match '(?i)\.etl')
    }
}

Log "start v2.1 (48 h, 10-minute segments, pkt-size 64, flags 0x010, file-size 256, comp nics)"

$failures = 0
$foreignWaits = 0
$pktmonMutex = New-Object System.Threading.Mutex($false, "Local\IntegrityGuardPktmon")
# Resumable: the 48-hour budget is counted from the first start, stored on disk, so a reboot or a
# new logon continues the same run instead of starting over. Time while the PC is off is not captured.
$startFile = Join-Path $out "start-utc.txt"
if (-not (Test-Path $startFile)) { (Get-Date).ToUniversalTime().ToString("o") | Out-File -FilePath $startFile -Encoding ascii }
$activeFile = Join-Path $out "active-seconds.txt"
$active = if (Test-Path $activeFile) { [double]::Parse((Get-Content $activeFile -Raw).Trim(), $inv) } else { 0.0 }
$seg = 0
# The budget counts only time that pktmon actually captured (measured), not waiting, failed starts,
# or time with the PC off.
while ($active -lt 48 * 3600) {
    if (Test-Path (Join-Path $out "STOP")) { Log "STOP file found; ending"; break }

    # The application owns pktmon while it runs: wait instead of fighting it, then resume.
    if (Test-AppOwnsPktmon) {
        Log "IntegrityGuard is running; waiting (it owns pktmon)"
        Start-Sleep -Seconds 60
        continue
    }

    $state = Get-PktmonState
    if ($state.Denied) {
        Log ("pktmon access denied (exit " + $state.Code + "): this task must run elevated; ending. Output: " + $state.Text)
        break
    }
    if ($state.Active) {
        # Another ETL session may be stale or belong to someone else: never touch it, retry instead.
        $foreignWaits++
        if ($foreignWaits -gt 60) { Log "another pktmon session stayed active for 1 hour; ending without touching it"; break }
        # Record who holds pktmon: the session's ETL path names its owner (the app uses integrityguard-pktmon-*).
        $holderEtl = [regex]::Match($state.Text, '(?im)([A-Z]:\\[^\r\n]*?\.etl)').Groups[1].Value
        if ($foreignWaits -eq 1) {
            $snapshot = Join-Path $out ("foreign-session-" + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ") + ".txt")
            Set-Content -Path $snapshot -Value $state.Text -Encoding ascii
            Log ("another pktmon session is active; holder etl: " + $holderEtl + "; status saved to " + $snapshot)
        }
        if ($foreignWaits % 10 -eq 0) { Log ("another pktmon session is still active; waiting (" + $foreignWaits + "/60); holder etl: " + $holderEtl) }
        Start-Sleep -Seconds 60
        continue
    }
    $foreignWaits = 0

    # Shared lock with the app (integrityguard/pktmon_lock.py): whoever holds the mutex owns the Pktmon session.
    $held = $false
    try { $held = $pktmonMutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) {
        $foreignWaits++
        if ($foreignWaits -gt 60) { Log "app kept the pktmon lock for 1 hour; ending"; break }
        if ($foreignWaits % 10 -eq 1) { Log "app holds the pktmon lock; waiting" }
        Start-Sleep -Seconds 60
        continue
    }

    $seg++
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $etl = Join-Path $out ("seg-" + $stamp + ".etl")
    $pcap = Join-Path $out ("seg-" + $stamp + ".pcapng")
    $startOut = (& pktmon start --capture --comp nics --pkt-size 64 --flags 0x010 --file-size 256 --file-name $etl 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        $pktmonMutex.ReleaseMutex()
        $failures++
        Log ("segment " + $seg + ": pktmon start failed (exit " + $LASTEXITCODE + ", failure " + $failures + "): " + $startOut)
        Remove-Item $etl -ErrorAction SilentlyContinue
        if ($failures -ge 3) { Log "three failed starts in a row; ending"; break }
        Start-Sleep -Seconds 60
        continue
    }

    $t0 = Get-Date
    Start-Sleep -Seconds 600
    pktmon stop 2>&1 | Out-Null
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-Null
    $pktmonMutex.ReleaseMutex()
    # Real elapsed time of a segment that did start counts toward the budget, whatever its outcome.
    $active += ((Get-Date) - $t0).TotalSeconds
    [math]::Round($active, 1).ToString($inv) | Out-File -FilePath $activeFile -Encoding ascii
    # Refresh the metrics page after every segment; a failure here must never stop the capture.
    try { & $py (Join-Path $root "tools\maintenance\build_metrics_dashboard.py") 2>&1 | Out-Null } catch { Log ("dashboard refresh failed: " + $_) }

    if ((Test-Path $pcap) -and ((Get-Item $pcap).Length -gt 24)) {
        $failures = 0
        $result = (& $py (Join-Path $root "tools\lab\ingest_fresh_segment.py") $pcap 2>&1 | Out-String).Trim()
        $ingestCode = $LASTEXITCODE
        Log ("segment " + $seg + ": " + $result)
        # ingest_fresh_segment.py returns 0 even on IngestError and prints {"ok": false}; check the JSON too.
        if (($ingestCode -ne 0) -or ($result -match '"ok":\s*false')) {
            Log ("segment " + $seg + ": ingest failed; pcapng kept for inspection: " + $pcap)
        }
        Remove-Item $etl -ErrorAction SilentlyContinue
    } else {
        $failures++
        Log ("segment " + $seg + ": no packets converted (failure " + $failures + ")")
        Remove-Item $etl -ErrorAction SilentlyContinue
        if ($failures -ge 2) { Log "two empty segments in a row; ending"; break }
    }
}
Log "done"
