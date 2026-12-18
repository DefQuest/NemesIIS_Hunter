# Change log

## Unreleased

- New: reads the HTTP.sys error logs (HTTPERR). Requests they refused are listed as unmatched, never as a page. Skip with `-NoHttpErr` or `-HttpErrPath none`.
- New: Defender 1116/1117 `SuspVbBreakOut` (T1190), ASP.NET compile errors 1309/1310 (T1190), and Windows PowerShell 400 download-and-run commands (T1059.001, T1105).
- New: download-and-run in memory (`iex (irm ...)`) is `Confirmed` T1105.
- New: skip one source for a run with `-NoIisLogs`, `-NoEventLogs`, `-NoSysmon`, `-NoHayabusa`, `-NoMft` or `-NoAmcache`.
- Removed: `-Mode`. It only controlled whether payloads were printed to the console. The files were the same, so the option is gone. Use `-Quiet` to reduce console output.
## 4.0

First public version.

- Links `.compiled` files to IIS requests, by request ID or by time.
- Finds what each attacker IP did in Windows event logs, with Hayabusa alerts if available.
- Follows files in `$MFT` and `$J`, and looks up their SHA1 in Sysmon and Amcache.
- Names MITRE ATT&CK techniques, with how sure each one is and its proof.
- Keeps several attackers apart, each with its own time window.
