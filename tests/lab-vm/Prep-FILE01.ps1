# Pre-run cleanup on FILE01 for the second-generation live lab run.
# Runs as Administrator on FILE01. Removes artifacts left by earlier tests so
# the live FILE01 service install/logon events are fresh.
$ErrorActionPreference = 'Continue'
$log = 'C:\Lab\prep.log'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }
Say "FILE01 prep starting user=$env:USERNAME"
try {
    $svc = Get-Service -Name UpdSvc -ErrorAction SilentlyContinue
    if ($svc) {
        Say "Stopping/removing existing UpdSvc"
        Stop-Service -Name UpdSvc -Force -ErrorAction SilentlyContinue
        & sc.exe delete UpdSvc | Out-Null
        Start-Sleep -Seconds 2
    }
    foreach ($f in 'upd.exe', 's.txt') { Remove-Item -LiteralPath (Join-Path 'C:\Windows\Temp' $f) -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath 'C:\Lab\collect.zip' -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'C:\Lab\collect' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'C:\Lab\it-hassan-patch.txt' -Force -ErrorAction SilentlyContinue
    Say ("Finance files: " + @(Get-ChildItem 'C:\Shares\Finance' -File -ErrorAction SilentlyContinue).Count)
    Say ("lab_admin present: " + [bool](Get-LocalUser -Name lab_admin -ErrorAction SilentlyContinue))
    Say ("Sysmon64: " + (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue).Status)
    Say 'DONE'
} catch {
    Say "ERROR: $_"
    exit 1
}
