@echo off
C:\Lab\KAPE\kape.exe --tsource C: --tdest C:\Lab\kapeout --target "$J,Amcache,SRUM,RegistryHivesSystem" --vss > C:\Lab\kape.log 2>&1
echo KAPE_EXIT=%ERRORLEVEL% >> C:\Lab\kape.log
powershell -NoProfile -Command "if (Test-Path C:\Lab\kape.zip) { Remove-Item C:\Lab\kape.zip -Force }; if (Test-Path C:\Lab\kapeout) { Compress-Archive -Path C:\Lab\kapeout -DestinationPath C:\Lab\kape.zip -Force }" >> C:\Lab\kape.log 2>&1
echo ZIP_EXIT=%ERRORLEVEL% >> C:\Lab\kape.log
