# Build-LabArtifacts

Builds made-up evidence from a scenario file, for the tests and for the sample
output. Nothing in the folder it writes is a working attack: every command is
only text, and no program from the scenario is ever started.

```powershell
# without the forensic tools: the $MFT/$J CSV files are made by the test library
.\tests\Build-LabArtifacts.ps1 -Scenario .\tests\Scenarios\FullChain.psd1 -Out $env:TEMP\nh_lab

# with the tools: MFTECmd.exe reads the $MFT and $J
.\tests\Build-LabArtifacts.ps1 -Scenario .\tests\Scenarios\FullChain.psd1 -Out $env:TEMP\nh_lab -ToolsPath 'H:\winwows disk forewnsics tools\Eric suite net10'
```

Then run the tool on it:

```powershell
.\NemesIIS_Hunter.ps1 -Path $env:TEMP\nh_lab -HayabusaPath $env:TEMP\nh_lab\Hayabusa.json -OutputDir $env:TEMP\nh_lab_out
```

Use `-WithoutCompiled` to build the same day without the injected `.compiled`
pages, and `-BaseDate` to move the whole day.

## What it writes

- `C\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\ab1\ef5\`
  - one `default.aspx.<hex>.compiled` page per `Compiled` row.
- `C\inetpub\logs\LogFiles\W3SVC1\u_ex<yymmdd>.log` - normal browsing, scanner
  probes, one request per compiled row, and the requests that have no page file.
  A week of older logs (normal traffic and scanner noise, see the scenario's
  `OldLogs`) is written next to it by `tests/Build-OldIisLogs.ps1`; the day of
  the attack is never overwritten.
- `C\Windows\System32\LogFiles\HTTPERR\httperr1.log` - the refused request.
- `C\Windows\System32\winevt\Logs\Security.xml`, `Sysmon.xml`, `System.xml` -
  event logs in time order, with the process starts that the web server's
  commands made, plus ordinary noise.
- `C\Windows\System32\inetsrv\config\applicationHost.config` - the IIS site and
  its log folder.
- `C\$MFT` and `C\$Extend\$J` - the file system history, read with MFTECmd into
  `C\csv` when `-ToolsPath` is given (otherwise written as CSV by the test
  library).
- `C\amc\1_Amcache_UnassociatedFileEntries.csv` - Amcache entries in the shape
  AmcacheParser writes. (The Amcache hive itself is not built: RegLoadAppKey
  needs an existing hive file, and this session cannot save one.)
- `Hayabusa.json` - the alerts, in Hayabusa's JSON shape.
- `TRUTH.txt` - what the tool must report, as a JSON dump of the scenario's
  `Truth`.
