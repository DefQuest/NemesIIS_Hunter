# IT.Hassan remediation on WEB01 (lab): backs up the site, removes the vulnerable
# loader page, resets the site admin password, and recycles the app pool.
# It intentionally does NOT rotate the machineKey (the remediation mistake the
# lab demonstrates: old keys remain in the live web.config and in the backup).
# Runs as Administrator on WEB01.
$ErrorActionPreference = 'Stop'
$log = 'C:\Lab\it-hassan-patch.txt'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }

try {
    $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
    $site = 'elhawamdeya.com'
    $pool = 'ElhawamdeyaPool'
    $root = 'C:\inetpub\elhawamdeya'
    $backupDir = 'C:\Backups'
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    Say 'IT.Hassan remediation starting'

    $before = @(Get-Process w3wp -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id) -join ','
    Say "w3wp PIDs before: $before"

    # 1) Backup the whole site (includes web.config with the old machineKey).
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $backup = Join-Path $backupDir "elhawamdeya-backup-$stamp.zip"
    Compress-Archive -Path (Join-Path $root '*') -DestinationPath $backup -Force
    $bh = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
    Say "Backup: $backup SHA256=$bh"

    # 2) Patch: remove the vulnerable lab loader page and the old updates page.
    foreach ($f in 'Lab.aspx', 'updates.aspx') {
        $p = Join-Path $root $f
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force; Say "Removed $p" } else { Say "$p not present" }
    }

    # 3) Reset the site administrator password in web.config; keep machineKey.
    $wc = Join-Path $root 'web.config'
    $text = [IO.File]::ReadAllText($wc)
    # Repository copies replace the lab-chosen password with a placeholder;
    # the operator's local Build copy contains the actual password and is deployed.
    $newText = [regex]::Replace($text, '(<add key="AdminPassword" value=")[^"]*(")', '${1}<NEW_ADMIN_PASSWORD>${2}')
    if ($newText -eq $text -and $text -notmatch '<NEW_ADMIN_PASSWORD>') { throw 'Could not update AdminPassword in web.config' }
    [IO.File]::WriteAllText($wc, $newText, (New-Object System.Text.UTF8Encoding($false)))
    if ($newText -match '(?s)<machineKey[^>]*validationKey="([0-9A-Fa-f]+)"[^>]*decryptionKey="([0-9A-Fa-f]+)"') {
        Say ("machineKey left unchanged: validationKey starts " + $Matches[1].Substring(0,8) + ", decryptionKey starts " + $Matches[2].Substring(0,8))
    } else { Say 'WARNING: machineKey not found in web.config after patch' }
    Say 'AdminPassword reset in web.config'

    # 4) Recycle the app pool to kill the in-memory shell worker process.
    & $appcmd recycle apppool /apppool.name:$pool | Out-Null
    Start-Sleep -Seconds 4
    $after = @(Get-Process w3wp -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id) -join ','
    Say "w3wp PIDs after: $after"

    # 5) Verify expected site responses.
    $codeDefault = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' 'http://127.0.0.1/Default.aspx' 2>$null)
    $codeLoader  = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' 'http://127.0.0.1/Lab.aspx?step=1' 2>$null)
    $codeAdmin   = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' 'http://127.0.0.1/admin/Default.aspx' 2>$null)
    Say "After patch: Default.aspx=$codeDefault Lab.aspx=$codeLoader admin(no cookie)=$codeAdmin"
    Say 'DONE'
} catch {
    Say "ERROR: $_"
    exit 1
}
