# Health check of the lab: WEB01, FILE01 and Kali. Changes nothing except one
# test file written by step 1. Prints one PASS or FAIL line per check.
param([string]$Kali = '10.0.0.102')
$cfg = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Lab.config.psd1')
function P($name, $ok) { if ($ok) { "PASS $name" } else { "FAIL $name" } }
$web = try { (Invoke-WebRequest "http://$($cfg.Machines.WEB01.IP)/Lab.aspx?step=0" -UseBasicParsing -TimeoutSec 20).Content } catch { "ERROR: $_" }
P 'WEB01 answers on Lab.aspx' ($web -match 'STEP UNKNOWN')
P 'FILE01 answers on port 445' (Test-NetConnection $cfg.Machines.FILE01.IP -Port 445 -InformationLevel Quiet)
P 'Kali answers' (Test-Connection -ComputerName $Kali -Count 1 -Quiet)
try { Invoke-WebRequest "http://$($cfg.Machines.WEB01.IP)/Lab.aspx?step=1" -UseBasicParsing -TimeoutSec 30 | Out-Null } catch { }
& net.exe use "\\$($cfg.Machines.WEB01.IP)\C$" /delete 2>$null | Out-Null
& net.exe use "\\$($cfg.Machines.WEB01.IP)\C$" $cfg.AdminPassword /user:Administrator 2>$null | Out-Null
P 'step 1 wrote oaaaa1.txt' (Test-Path "\\$($cfg.Machines.WEB01.IP)\C$\Windows\Temp\oaaaa1.txt")
& net.exe use "\\$($cfg.Machines.WEB01.IP)\C$" /delete 2>$null | Out-Null
