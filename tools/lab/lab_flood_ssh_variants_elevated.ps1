# Elevated: new held-out flood and SSH variants, lab subnet only (attacker 172.20.0.5 -> victim 172.20.0.10).
# Rate-capped: flood at most 200 packets per second, SSH at most one attempt every 0.5 s. Each scenario runs
# under its own pktmon session, journal entry before and after, pcapng per scenario.
# REFUSES to run while another pktmon session is active (for example the FreshHostCapture task), so it cannot
# interrupt the 48-hour host capture. Run it only after that capture has ended.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "flood-ssh-variants-run.txt"
$attackerMac = "00:15:5d:00:7e:05"
$attackerIp = "172.20.0.5"
$victimIp = "172.20.0.10"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Remove-Item $progress -ErrorAction SilentlyContinue
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }

# Every command is checked against the lab subnet before it runs.
if (-not ($victimIp -like "172.20.0.*") -or -not ($attackerIp -like "172.20.0.*")) { Log "refused: target outside 172.20.0.0/24"; exit 1 }

$scenarios = @(
    @{ id = "flood-04"; label = "attack:udp_flood_dns_port"; tool = "hping3"; server = $false;
       activity = "UDP flood to port 53 at about 200 packets per second for 90 seconds";
       cmd = "sudo timeout 90 hping3 --udp -p 53 -i u5000 $victimIp >/dev/null 2>&1; echo done" },
    @{ id = "flood-05"; label = "attack:syn_flood_low_rate"; tool = "hping3"; server = $false;
       activity = "TCP SYN flood to port 80 at about 50 packets per second for 90 seconds";
       cmd = "sudo timeout 90 hping3 -S -p 80 -i u20000 $victimIp >/dev/null 2>&1; echo done" },
    @{ id = "ssh-03"; label = "attack:ssh_auth_attempts_fast"; tool = "ssh"; server = $false;
       activity = "300 SSH connections with failing password authentication, 2 per second";
       cmd = "for i in `$(seq 1 300); do ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new labuser@$victimIp true >/dev/null 2>&1; sleep 0.5; done; echo done" },
    @{ id = "ssh-04"; label = "attack:ssh_auth_attempts_slow"; tool = "ssh"; server = $false;
       activity = "60 SSH connections with failing password authentication, one every 5 seconds";
       cmd = "for i in `$(seq 1 60); do ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new labuser@$victimIp true >/dev/null 2>&1; sleep 5; done; echo done" }
)

foreach ($sc in $scenarios) {
    $start = Utc
    Journal @{ scenario_id = $sc.id; label = $sc.label; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $start;
               attacker_mac = $attackerMac; attacker_ip = $attackerIp; victim_ip = $victimIp; tool = $sc.tool;
               operator = "pavel"; activity = $sc.activity; status = "open-before-start" }
    Log ("start " + $sc.id + " " + $start)
    $etl = Join-Path $dir ($sc.id + ".etl")
    $pcap = Join-Path $dir ($sc.id + ".pcapng")
    Remove-Item $etl, $pcap -ErrorAction SilentlyContinue
    Assert-PktmonStopped
    pktmon start --capture --comp all --file-name $etl 2>&1 | Out-String | ForEach-Object { Log ("pktmon start: " + $_.Trim()) }
    Assert-PktmonOwned -EtlPath $etl
    Start-Sleep -Seconds 2
    $run = ssh -i $key -o BatchMode=yes pavel@$attackerIp $sc.cmd 2>&1 | Out-String
    Log ("run: " + $run.Trim())
    Start-Sleep -Seconds 2
    Stop-PktmonOwned -EtlPath $etl | ForEach-Object { Log ("pktmon stop: " + $_.Trim()) }
    $end = Utc
    pktmon etl2pcap $etl --out $pcap 2>&1 | Out-String | ForEach-Object { Log ("etl2pcap: " + $_.Trim()) }
    Journal @{ scenario_id = $sc.id; label = $sc.label; lab_subnet = "172.20.0.0/24"; start_utc = $start; end_utc = $end;
               attacker_mac = $attackerMac; attacker_ip = $attackerIp; victim_ip = $victimIp; tool = $sc.tool;
               operator = "pavel"; activity = $sc.activity; pcapng = (Split-Path $pcap -Leaf) }
    Log ("end " + $sc.id + " " + $end)
}
Log ("done " + (Get-Date -Format o))
