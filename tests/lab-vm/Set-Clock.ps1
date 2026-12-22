param([Parameter(Mandatory)][string]$Stamp)
try {
    $t = [datetime]::ParseExact($Stamp, 'yyyyMMddTHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
    Set-Date -Date ($t.ToLocalTime()) | Out-Null
    Start-Sleep -Milliseconds 200
    "requested=$($t.ToUniversalTime().ToString('o')) now=$((Get-Date).ToUniversalTime().ToString('o'))" | Set-Content -LiteralPath 'C:\Lab\clock.txt'
} catch {
    "ERROR $($_.Exception.Message)" | Set-Content -LiteralPath 'C:\Lab\clock.txt'
}
