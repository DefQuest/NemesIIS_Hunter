# Deploys the elhawamdeya.com site on WEB01 from C:\Lab\elhawamdeya-src.
# Runs as Administrator on WEB01 (scheduled task or local console).
$ErrorActionPreference = 'Stop'
$log = 'C:\Lab\site-deploy.txt'
function Say($m) { $line = "$(Get-Date -Format o)  $m"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }

try {
    $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
    $site = 'elhawamdeya.com'
    $pool = 'ElhawamdeyaPool'
    $root = 'C:\inetpub\elhawamdeya'
    $src  = 'C:\Lab\elhawamdeya-src'

    Say 'Deploy starting'
    & $appcmd delete site $site 2>$null | Out-Null
    & $appcmd delete apppool $pool 2>$null | Out-Null
    Start-Sleep -Seconds 2

    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    & robocopy $src $root /E /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'App_Data') | Out-Null
    New-Item -ItemType Directory -Force -Path 'C:\Lab' | Out-Null
    Remove-Item -LiteralPath 'C:\Lab\admin-access.log' -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'C:\Lab\run-error.txt' -Force -ErrorAction SilentlyContinue

    & $appcmd add apppool /name:$pool /managedRuntimeVersion:v4.0 /managedPipelineMode:Integrated | Out-Null
    & $appcmd set apppool /apppool.name:$pool /processModel.identityType:LocalSystem | Out-Null
    & $appcmd set apppool /apppool.name:$pool /enable32BitAppOnWin64:false | Out-Null
    & $appcmd set apppool /apppool.name:$pool /processModel.idleTimeout:00:00:00 | Out-Null

    & $appcmd add site /name:$site /id:2 /physicalPath:$root /bindings:"http/*:80:$site" | Out-Null
    & $appcmd set app "elhawamdeya.com/" /applicationPool:$pool | Out-Null
    & $appcmd set site $site "/+bindings.[protocol='http',bindingInformation='*:80:www.elhawamdeya.com']" | Out-Null
    Say 'Site and app pool created'

    # Enable the Host (cs-host) W3C log field for this site, and keep the default fields.
    $fields = 'Date, Time, ClientIP, UserName, ServerIP, Method, UriStem, UriQuery, TimeTaken, HttpStatus, Win32Status, ServerPort, UserAgent, HttpSubStatus, Referer, Host'
    & $appcmd set config -section:system.applicationHost/sites "/[name='$site'].logFile.logExtFileFlags:$fields" /commit:apphost | Out-Null
    Say "logExtFileFlags exit=$LASTEXITCODE"

    $hosts = "$env:windir\System32\drivers\etc\hosts"
    $ht = Get-Content -LiteralPath $hosts -Raw -ErrorAction SilentlyContinue
    if ($ht -notmatch 'elhawamdeya\.com') { Add-Content -LiteralPath $hosts -Value '127.0.0.1 elhawamdeya.com www.elhawamdeya.com' }
    Say 'Hosts entry ensured'

    Start-Sleep -Seconds 2
    $code = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: elhawamdeya.com' 'http://127.0.0.1/Default.aspx' 2>$null)
    Say "Default.aspx via Host header -> $code"
    $code2 = (& "$env:windir\System32\curl.exe" -s -o NUL -w '%{http_code}' -H 'Host: www.elhawamdeya.com' 'http://127.0.0.1/ar/Default.aspx' 2>$null)
    Say "ar/Default.aspx via www Host header -> $code2"

    $cfg = Get-Content -LiteralPath "$env:windir\System32\inetsrv\config\applicationHost.config" -Raw
    $siteMatch = [regex]::Match($cfg, '(?s)<site name="elhawamdeya\.com".*?</site>')
    if ($siteMatch.Success) { Say ("Site config: " + ($siteMatch.Value -replace '\s+', ' ')) } else { Say 'Site config not found' }
    Say 'DONE'
} catch {
    Say "ERROR: $_"
    exit 1
}
