# Documentation plan

This page is the plan for the new NemesIIS Hunter docs. Nothing below is written yet.
Read it, change what you want, and say "go" when it looks right.

## Who the docs are for

Someone who has never used the tool, and maybe never read PowerShell.
So every page uses short sentences, explains each word the first time
(for example "IIS log" or "event log"), and shows real commands you can copy.

## What will be made

Four changes, in this order:

| # | File | What it is | About how long |
|---|---|---|---|
| 1 | `docs/SUMMARY.md` | One page: what the tool is, in plain words | 1 page |
| 2 | `docs/USAGE.md` | Step by step: install, run, read the results | 3-4 pages |
| 3 | `docs/EXPLANATION.md` | How the code works, part by part, with line numbers | 8-12 pages |
| 4 | `README.md` | Add a short "Documentation" list that links to 1-3 | a few lines |

Order reason: the summary is the easiest door in, usage is what most people need next,
and the code walkthrough is for people who want to check or change the tool.

## Rules for all pages

- Plain ASCII text where possible (no fancy quotes or dashes), so it shows right everywhere.
- Every claim about the code points to the place in the code, written as `file:line`,
  for example `NemesIIS_Hunter.ps1:196`. Line numbers are taken from the current `main`.
- Small Mermaid diagrams (simple boxes and arrows that GitHub draws by itself)
  only where a picture is clearer than words.
- Reuse the pictures already in `docs/` (`how-it-works.svg`, `timeline.svg`,
  `attack-graph.svg`) instead of making new ones.
- Repeat the README warning: results can be wrong, always check them against the raw evidence.

---

## 1. `docs/SUMMARY.md` (one page)

Sections:

1. **What it is** - one PowerShell script that reads evidence copied from an IIS web server
   and shows what an attacker did through NemesIIS (CVE-2026-142748), as one timeline.
2. **Who it is for** - incident responders and anyone asked to check an IIS server after
   this attack. No coding needed to run it.
3. **What goes in** - a short table: `.compiled` files (needed), IIS logs, event logs,
   `$MFT` and `$J`, `Amcache.hve`, and the optional helper tools (Hayabusa, MFTECmd, AmcacheParser).
4. **What comes out** - the result files (`Summary.txt`, `Timeline.csv`, `Attackers.csv`,
   `MITRE_Techniques.csv`, `File_History.csv`, `Host_Events.csv`, `By_IP` folder) with one line each.
5. **What it does not do** - it does not change the evidence, does not need internet,
   has no exploit, does not draw graphs.
6. **Where to go next** - links to USAGE and EXPLANATION.

## 2. `docs/USAGE.md` (step by step)

Sections:

1. **Before you start** - Windows PowerShell 5.1, the evidence copied into one folder,
   and (if you scan the live computer with `-Path C:\`) an administrator window.
2. **Step 1: Install offline** with `Install_NemesIIS_Hunter.ps1`
   - What it does: the whole script is packed inside the installer (gzip + Base64),
     so it works with no internet.
   - The command to run it, and `-Destination` to choose the folder.
   - The SHA-256 check: what a hash is in one sentence, what "Hash OK" means, and what
     to do on "Hash mismatch" (do not use the file; get a fresh copy).
   - How to check the hash yourself with `Get-FileHash`.
   - Or: skip the installer and just copy `NemesIIS_Hunter.ps1`.
3. **Step 2: Put the evidence in place** - the folder layout the tool looks for
   (taken from the "Evidence it uses" table), and that it finds the folders by itself.
4. **Step 3: Run it with `-Path`** - the basic command, then common extras:
   `-OutputDir`, `-Quiet`, `-EventScan Lightweight`, `-Format JSON`, `-ToolsPath`,
   and how to point at helper tools or their finished results
   (`-HayabusaPath`, `-FileSystemPath`, `-AmcachePath`, or `none` to skip).
5. **Step 4: Read the output** - open `Summary.txt` first, then `Timeline.csv`.
   Explain the "how sure" columns in plain words: `Match`, `IPBasis`, `MITRE` state,
   `FileSHA1Source`. Point to the `sample` folder as a worked example.
6. **Known false positives** - cases where the tool can flag something harmless, each with
   "why it happens" and "how to check":
   - scanners and pen-test traffic (odd User-Agent, odd verbs, encoded URLs) that hit the
     server but did not succeed;
   - legitimate double-encoded or long URLs from some apps;
   - events that only fall in the same time window ("Not tied to the attacker", "Time window only");
   - Hayabusa tags alone ("Hayabusa hint");
   - real Windows/ASP.NET programs and compilers in unusual setups.
   (The exact list will be checked against the code before writing.)
7. **When something goes wrong** - the common warnings (missing tool, damaged event log,
   path not found) and what they mean.
8. **Reporting a problem** - open an issue with the version and the message.

## 3. `docs/EXPLANATION.md` (how the code works)

Follows the script from top to bottom, the same order it runs.
Each part: what it is for (one or two sentences), how it works, line references,
and a small example where it helps.

1. **The big picture** - one Mermaid flow diagram of the stages:
   find evidence -> `.compiled` files -> IIS logs -> match -> event logs / Hayabusa
   -> SHA1 -> file history -> timeline -> MITRE -> attackers -> save.
   The script's own stage numbers (0, 1, 2, 3a-3c, 4, 5, 5b-5g, 6) are used as signposts.
2. **Parameters and help** - the `param` block (`NemesIIS_Hunter.ps1:121`), `-Help`
   and `Show-Usage` (`:322`), and input clean-up (`:379`).
3. **Auto-discovery of the evidence folders** - stage 0 (`:400`): how it finds the
   Temporary ASP.NET Files, IIS log folders (including ones named in the IIS settings),
   event logs, `$MFT`/`$J`, Amcache, and the helper tools (`Find-Tool`, `:482`).
4. **The detection rules (regex and scoring)** (`:182`)
   - `$fastFilter` (`:188`): a quick first check so only odd-looking lines get the slow, full check.
   - `Get-UriScore` (`:196`): how points are added, and what 3 ("suspicious") and 5+ ("attack") mean.
   - Each rule in plain words: double encoding, overlong UTF-8, commands in the query string,
     suspect User-Agent, weird HTTP verbs.
   - Request-level scoring: how URL, agent and verb points add up for one request.
   - `ConvertFrom-PercentEncoding` (`:173`) and `Get-PayloadInfo` (`:213`).
   - "What is normal on a Windows web server" (`:239`): the checks that stop normal
     programs being flagged (`Test-WebServer`, `Test-Helper`, `Test-DismHost`,
     `Get-NormalFile`, `Test-BuiltInScript`, `Test-FakeName`).
5. **The IIS log parser** - stage 2 (`:587`): reading W3C logs, the `#Fields` line,
   and handling odd or broken lines.
6. **The `.compiled` file analysis** - stage 1 (`:558`): what these files are, what the
   script takes out of them, and stage 3 (`:663`-`:723`): the exact match on request ID,
   the clock check, and the time match (Exact / Probable / Ambiguous / None).
7. **Attacker IPs and time windows** - stage 4 (`:724`-`:843`).
8. **Event logs and Hayabusa** - stage 5 (`:844`): safe reading of copied logs
   (`Read-EventXml`, `:845`), decoding `-EncodedCommand`, and Hayabusa results
   (`Read-HayabusaFile`, `:1462`); linking each event to an IP (`IPBasis`).
9. **SHA1 lookup from Sysmon and Amcache** - `Get-FileSha1` (`:1005`) and stage 5e1 (`:1645`):
   why the hash must belong to the right version of the file.
10. **File history from `$MFT` and `$J` with MFTECmd** - stage 5f (`:1682`): creation,
    renames and deletion of files.
11. **Steps and the timeline** - stage 5c (`:1631`) and 5d (`:1997`): request -> command
    -> request that read the output, merged into one timeline.
12. **MITRE ATT&CK mapping** - stage 5g (`:2081`): the `$attackNames` table, how commands
    are split (`Get-CommandParts`, `:2112`) and tagged (`Get-PartTechniques`, `:2146`),
    and the states Confirmed / Likely / Not tied / Hint. Includes T1027 and T1071.001.
13. **Attackers table** - stage 5e (`:2405`), `Add-Trait`.
14. **Saving the output** - stage 6 (`:2470`), `Save-Rows`, and `ConvertTo-SafeText`
    (`:167`), which stops evidence text from becoming spreadsheet formulas.
15. **The banner** - `Show-NemesIISBanner` (`:297`), and why the file must be saved
    as UTF-8 with BOM (the box-drawing characters break in PowerShell 5.1 otherwise).
    Note: the comment at `:140` still says "keep this file pure ASCII"; the doc will
    explain the real rule.
16. **The installer** - how `Install_NemesIIS_Hunter.ps1` unpacks and checks the script
    (`Install_NemesIIS_Hunter.ps1:1113`-`:1151`).
17. **The tests** - one paragraph on `tests/Test-NemesIIS_Hunter.ps1`.

## 4. `README.md` change

Add a short "Documentation" section near the top, after the first command:

```
## Documentation
- [Summary](docs/SUMMARY.md) - the tool on one page
- [Usage](docs/USAGE.md) - install, run and read the results, step by step
- [How it works](docs/EXPLANATION.md) - the code, part by part
```

Nothing else in the README changes.

## How the work will be checked

- Every `file:line` reference is checked against the code before committing.
- Every command in USAGE is checked for the right option names against the `param` block.
- Mermaid diagrams are kept simple so GitHub can draw them.
- All work is committed on the branch `docs/beginner-docs`. Nothing is pushed without your yes.

## Facts already checked

- The SHA-256 inside the installer (`345726...574C`) matches the current `NemesIIS_Hunter.ps1`.
- The script starts with a UTF-8 BOM and has 13 non-ASCII lines (the banner).
