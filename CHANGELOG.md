# Change log

## 4.2

- New: runs without `.compiled` files when the IIS logs hold the attack. The collection is found by its other files, and attack requests without a page file become timeline rows (match value `No file`), which never raise an attacker's result above "May have worked".
- New: skip the `.compiled` files for a run with `-NoCompiled`.
- New: a process that Windows starts later from a task or service a web command created is linked to that command's request, instead of only by time.
- New: the note for programs an attacker often starts covers more of them (`bitsadmin`, `certutil`, `mshta`, `rundll32`, `regsvr32`, `schtasks`, `sc`, `net`, `net1`, `curl`, `cscript`, `wscript`, `wget`).
- Changed: a run with no `.compiled` files and no attack request now stops with a message instead of writing an empty result.

## 4.1

- New: interactive attack graph, `Attack_Timeline.html`. One offline HTML page with lanes, edge confidence, filters and presets, inspector with raw evidence, Evidence table, an Unmatched requests tab (refused, repeated and unmatched requests, grouped by IP), Manager view, print / PDF. Built before `IisLine`/`EventRecordId` are dropped; all text is escaped and inserted with `textContent` only. Skip with `-NoHtmlGraph`. Capped at 3000 items (changed/deleted files dropped first, then oldest, with warning).
- New: reads the HTTP.sys error logs (HTTPERR). Requests they refused are listed as unmatched, never as a page. Skip with `-NoHttpErr` or `-HttpErrPath none`.
- New: Defender 1116/1117 `SuspVbBreakOut` (T1190), ASP.NET compile errors 1309/1310 (T1190), and Windows PowerShell 400 download-and-run commands (T1059.001, T1105).
- New: download-and-run in memory (`iex (irm ...)`) is `Confirmed` T1105.
- New: skip one source for a run with `-NoIisLogs`, `-NoEventLogs`, `-NoSysmon`, `-NoHayabusa`, `-NoMft` or `-NoAmcache`.
- Removed: `-Mode`. It only controlled whether payloads were printed to the console. The files were the same, so the option is gone. Use `-Quiet` to reduce console output.
- Changed: `.xml` event logs are read as a stream of XML fragments. Files from `wevtutil qe /f:xml` (no root element) and logs cut off partway now work; the events read before the damage are kept, with a warning. A file with a DTD is still refused, with a clear message. Event XML is read without DTD or external resolver, with size limits.
- Changed: the web request score has more signs from the Sigma rule: a curly quote with a line separator, double-encoded separators and quotes, `#Const`/`#EndIf`/`Sub New`/`:",1)`/`=HttpContext.` (only with other signs), and `/../` variants (only with a long URI and VB code). A plain `/../` is still ignored.
- Changed: faster request lookup by request ID, and CSV cells that start with `=`, `+`, `-` or `@` get a leading quote.
## 4.0

First public version.

- Links `.compiled` files to IIS requests, by request ID or by time.
- Finds what each attacker IP did in Windows event logs, with Hayabusa alerts if available.
- Follows files in `$MFT` and `$J`, and looks up their SHA1 in Sysmon and Amcache.
- Names MITRE ATT&CK techniques, with how sure each one is and its proof.
- Keeps several attackers apart, each with its own time window.
