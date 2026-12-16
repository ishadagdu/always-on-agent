# Registers the CTI agent + dashboard as a Windows scheduled task that starts at
# logon and restarts on failure, so it keeps running across reboots.
#
#   powershell -ExecutionPolicy Bypass -File scripts\install-windows-task.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install-windows-task.ps1 -Uninstall
param(
    [string]$TaskName = "CTI-Threat-Intel-Agent",
    [int]$Port = 8765,
    [switch]$Uninstall
)

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Output "Removed scheduled task $TaskName"
    return
}

$root = Split-Path -Parent $PSScriptRoot
$python = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $python) { $python = (Get-Command python.exe).Source }

$action = New-ScheduledTaskAction -Execute $python -Argument "server.py --port $Port --no-key-prompt" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 5) -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -StartWhenAvailable

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description "Always-on cyber threat intelligence agent and dashboard (http://127.0.0.1:$Port)" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Output "Registered and started $TaskName. Dashboard: http://127.0.0.1:$Port"
