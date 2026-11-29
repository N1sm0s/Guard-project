# Elevated: additional lab attack families for held-out training data, lab subnet only
# (attacker 172.20.0.5 -> victim 172.20.0.10, subnet 172.20.0.0/24). All runs are rate-capped and time-limited.
# Families: UDP scan, FIN scan, host sweep, ICMP echo flood, HTTP login brute force, DNS query burst.
# Excluded on purpose: amplification or reflection (needs outside reflectors), ARP spoofing (can disrupt the
# Hyper-V host network), exploits of real vulnerabilities, anything that leaves 172.20.0.0/24.
# REFUSES to run while another pktmon session is active (FreshHostCapture), so it cannot interrupt the host capture.
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
. (Join-Path $PSScriptRoot 'pktmon_session.ps1')
Assert-PktmonStopped
$dir = Join-Path $root "outputs\lab\session"
$key = Join-Path $env:USERPROFILE ".ssh\ig_lab"
$progress = Join-Path $dir "more-attacks-run.txt"
$attackerMac = "00:15:5d:00:7e:05"
$attackerIp = "172.20.0.5"
$victimIp = "172.20.0.10"
$subnet = "172.20.0.0/24"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Remove-Item $progress -ErrorAction SilentlyContinue
function Log($text) { $text | Out-File -FilePath $progress -Append -Encoding utf8 }
function Utc { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
function Journal($obj) { ($obj | ConvertTo-Json -Compress) | Out-File -FilePath (Join-Path $dir "session-log.jsonl") -Append -Encoding utf8 }

# Every target is checked against the lab subnet before anything runs.
if (-not ($victimIp -like "172.20.0.*") -or -not ($attackerIp -like "172.20.0.*")) { Log "refused: target outside $subnet"; exit 1 }

$scenarios = @(
    @{ id = "scan-05"; label = "attack:port_scan_udp"; tool = "nmap"; server = $false;
       activity = "nmap UDP scan of the top 200 ports, max 100 packets per second";
       cmd = "sudo nmap -sU --top-ports 200 --max-rate 100 -n $victimIp | tail -2" },
    @{ id = "scan-06"; label = "attack:port_scan_fin"; tool = "nmap"; server = $false;
       activity = "nmap FIN scan of ports 1-2000, max 200 packets per second";
       cmd = "sudo nmap -sF -p 1-2000 --max-rate 200 -n $victimIp | tail -2" },
    @{ id = "scan-07"; label = "attack:host_sweep"; tool = "nmap"; server = $false;
       activity = "ping sweep of the lab subnet only, max 100 packets per second";
       cmd = "sudo nmap -sn --max-rate 100 -n $subnet | tail -2" },
    @{ id = "flood-06"; label = "attack:icmp_echo_flood_low_rate"; tool = "hping3"; server = $false;
       activity = "ICMP echo flood at about 100 packets per second for 60 seconds";
       cmd = "sudo timeout 60 hping3 --icmp -i u10000 $victimIp >/dev/null 2>&1; echo done" },
    @{ id = "http-01"; label = "attack:http_login_bruteforce"; tool = "curl"; server = $true;
       activity = "200 HTTP login POST attempts to port 8080 at 2 per second";
       cmd = "for i in `$(seq 1 200); do curl -s -o /dev/null -X POST -d 'user=admin&pass=wrong$i' http://${victimIp}:8080/login; sleep 0.5; done; echo done" },
    @{ id = "dns-01"; label = "attack:dns_query_burst"; tool = "dig"; server = $false;
       activity = "300 DNS queries at 10 per second to the lab victim on port 53";
       cmd = "for i in `$(seq 1 300); do dig @$victimIp +time=1 +tries=1 host$i.lab.test >/dev/null 2>&1; sleep 0.1; done; echo done" }
)

foreach ($sc in $scenarios) {
    if ($sc.server) {
        ssh -i $key -o BatchMode=yes pavel2@$victimIp "nohup python3 -m http.server 8080 --bind $victimIp >/tmp/httpd.log 2>&1 & echo started" 2>&1 | Out-String | ForEach-Object { Log ("server: " + $_.Trim()) }
        Start-Sleep -Seconds 2
    }
    $start = Utc
    Journal @{ scenario_id = $sc.id; label = $sc.label; lab_subnet = $subnet; start_utc = $start; end_utc = $start;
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
    if ($sc.server) {
        ssh -i $key -o BatchMode=yes pavel2@$victimIp "pkill -f 'http.server 8080'; echo stopped" 2>&1 | Out-String | ForEach-Object { Log ("server stop: " + $_.Trim()) }
    }
    Journal @{ scenario_id = $sc.id; label = $sc.label; lab_subnet = $subnet; start_utc = $start; end_utc = $end;
               attacker_mac = $attackerMac; attacker_ip = $attackerIp; victim_ip = $victimIp; tool = $sc.tool;
               operator = "pavel"; activity = $sc.activity; pcapng = (Split-Path $pcap -Leaf) }
    Log ("end " + $sc.id + " " + $end)
}
Log ("done " + (Get-Date -Format o))
