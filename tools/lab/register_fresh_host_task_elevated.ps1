# Elevated: register the logon task that resumes the 48-hour host capture after every reboot.
# The task runs elevated (no UAC prompt at logon), hidden, with a 3-day execution limit.
# It does not start the task now; it starts at the next logon. Log: outputs\lab\fresh_host\task-register.log
$ErrorActionPreference = "Continue"
$root = "F:\New\integrityguard"
$log = Join-Path $root "outputs\lab\fresh_host\task-register.log"
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
$user = "$env:USERDOMAIN\$env:USERNAME"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $root "tools\lab\fresh_host_capture_v2_elevated.ps1") + '"')
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 3)
try {
    Register-ScheduledTask -TaskName "FreshHostCapture" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    ("registered FreshHostCapture for " + $user + " at logon, highest privileges") | Out-File $log -Encoding utf8
} catch {
    ("registration failed: " + $_.Exception.Message) | Out-File $log -Encoding utf8
}
