param([string]$Tag = 'benign-13c', [int]$Minutes = 15)
# Elevated: one UDP request/response background session with a parameterised tag and length.
# Usage (elevated): lab_background_session_elevated.ps1 -Tag benign-13c -Minutes 15
# Journal before and after; unique file names per run; refuses to overwrite.
# Lab-only. Output names carry a run stamp so no earlier capture is overwritten.
# Elevated: benign-13, realistic UDP request/response background inside the lab (DNS-like lookups,
# new source port per request, reply expected). Lab-only. Journal before start; capture all components.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir ($Tag + "-run.txt")
$attackerMac = "00:15:5d:00:7e:05"
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }


# Copy the responder and client first: /tmp is cleared when the victim restarts, and a missing file used to fail silently.
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_responder.py") pavel2@172.20.0.10:/tmp/udp_responder.py 2>&1 | Out-String | ForEach-Object { Log ("copy responder: " + $_.Trim()) }
& scp -i $key -o BatchMode=yes (Join-Path $PSScriptRoot "udp_request_client.py") pavel@172.20.0.5:/tmp/udp_request_client.py 2>&1 | Out-String | ForEach-Object { Log ("copy client: " + $_.Trim()) }
ssh -i $key -o BatchMode=yes pavel2@172.20.0.10 "nohup python3 /tmp/udp_responder.py >/tmp/udp_responder.log 2>&1 & sleep 2; ss -lun | grep -q ':5300 ' && echo responder_ok_listening_5300 || echo NOT_listening_5300" 2>&1 | Out-String | ForEach-Object { Log ("responder: " + $_.Trim()) }
Start-Sleep -Seconds 2
$activity = "realistic UDP request/response background: DNS-like lookups, new source port per request, replies from victim, lab only"
$start = Utc
Journal @{ scenario_id = $Tag; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
           attacker_mac = $attackerMac; victim_ip = "172.20.0.10"; tool = "python3"; operator = "pavel";
           activity = $activity; status = "open-before-start" }
Log ("start " + $Tag + " " + $start)
$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$etl = Join-Path $dir ($Tag + "-" + $runStamp + ".etl")
$pcap = Join-Path $dir ($Tag + "-" + $runStamp + ".pcapng")
if ((Test-Path $pcap) -or (Test-Path $etl)) { Log "refusing to overwrite"; exit 1 }
Remove-Item $etl, $pcap -ErrorAction SilentlyContinue
    Assert-PktmonStopped
pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    Assert-PktmonOwned -EtlPath $etl
Start-Sleep -Seconds 2
$job = Start-Job -ScriptBlock { param($k, $secs) ssh -i $k -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 pavel@172.20.0.5 "python3 /tmp/udp_request_client.py $secs" 2>&1 | Out-String } -ArgumentList $key, ($Minutes * 60)
if (Wait-Job $job -Timeout (($Minutes * 60) + 600)) { $run = [string](Receive-Job $job) } else { Stop-Job $job; $run = "TIMEOUT: client did not return within 2400 s" }
Remove-Job $job -Force -ErrorAction SilentlyContinue
Log ("run: " + $run.Trim())
Start-Sleep -Seconds 2
Stop-PktmonOwned -EtlPath $etl | ForEach-Object { Log ("pktmon stop: " + $_.Trim()) }
$end = Utc
pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
Journal @{ scenario_id = $Tag; label = "benign"; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
           attacker_mac = $attackerMac; victim_ip = "172.20.0.10"; tool = "python3"; operator = "pavel";
           activity = $activity; pcapng = (Split-Path $pcap -Leaf) }
Log ("end " + $end)
Log ("done " + (Get-Date -Format o))
