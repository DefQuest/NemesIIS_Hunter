# Plan: fix the NEMESIIS banner letters

Status: plan only. Nothing in the code is changed yet.

## 1. What is wrong (checked, not guessed)

The box is fine. Every row between the two `║` is exactly 66 characters wide,
so the right edge lines up. The problem is the **letters inside**.

The banner is in `NemesIIS_Hunter.ps1`, function `Show-NemesIISBanner`,
lines 307 to 312 (the six rows of big letters).

Letter by letter:

| Letter | Problem |
|---|---|
| Last **S** | It is not an S at all. Rows 3 and 4 are `█████╗` and `██╔══╝`, which is the middle of an **E**. A real S has `███████╗` then `╚════██║` there (the bar goes to the right side). Its left edge also wobbles: row 3 starts one column further right than rows 1, 2, 5. This is why you read it as "E". |
| First **S** (5th letter) | Rows 5 and 6 (`███████║`, `╚══════╝`) start one column too far right, so the bottom of the S leans right. |
| **N** | Squashed: row 1 is 8 wide, the other rows 9 wide, and the right leg of the N moves around. It looks fine at a glance but is not a clean N. |
| **E, M, E, I, I** | Correct. |

So your feeling was right: the last S needs its bottom half pulled to the **right** side
(that is what makes an S different from an E), and the shapes need one straight left edge.
Shifting single rows left or right would only hide the problem. The fix is to redraw
all six rows with one standard font (the "ANSI Shadow" font, the one the banner already
copies), so every letter has the same height and straight edges.

## 2. Before and after

Before (what is in the file now):

```
  ██╗  ██╗███████╗███╗   ███╗███████╗███████╗  ██╗ ██╗ ██████╗    
  ███╗ ██║██╔════╝████╗ ████║██╔════╝██╔════╝  ██║ ██║ ██╔════╝   
  ██╔██╗██║█████╗  ██╔████╔██║█████╗  ███████╗  ██║ ██║  █████╗   
  ██║╚████║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║  ██║ ██║ ██╔══╝    
  ██║ ╚███║███████╗██║ ╚═╝ ██║███████╗ ███████║  ██║ ██║ ██████╗  
  ╚═╝  ╚══╝╚══════╝╚═╝     ╚═╝╚══════╝ ╚══════╝  ╚═╝ ╚═╝ ╚═════╝  
```

After (the new rows; each is exactly 66 characters, 2 spaces margin on both sides,
one space between `S`, `I`, `I`, `S` like before):

```
  ███╗   ██╗███████╗███╗   ███╗███████╗███████╗ ██╗ ██╗ ███████╗  
  ████╗  ██║██╔════╝████╗ ████║██╔════╝██╔════╝ ██║ ██║ ██╔════╝  
  ██╔██╗ ██║█████╗  ██╔████╔██║█████╗  ███████╗ ██║ ██║ ███████╗  
  ██║╚██╗██║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║ ██║ ██║ ╚════██║  
  ██║ ╚████║███████╗██║ ╚═╝ ██║███████╗███████║ ██║ ██║ ███████║  
  ╚═╝  ╚═══╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝ ╚═╝ ╚═╝ ╚══════╝  
```

Look at the last letter now: row 3 is a full bar, row 4 has the bar on the right (`╚════██║`),
row 5 ends with `║` on the right. That is an S. Both S letters are now the same shape.

## 3. Step by step

Do the steps in order. Do not skip step 6: the installer stops working if you do.

### Step 1. Make a branch

```powershell
git switch main
git pull
git switch -c fix/banner-letters
```

### Step 2. Open the file the right way

Open `NemesIIS_Hunter.ps1` in **VS Code** (not Notepad, not PowerShell ISE).
Look at the bottom-right corner of VS Code. It must say **UTF-8 with BOM**.
If it says anything else, stop and ask: saving in the wrong encoding breaks the banner
in PowerShell 5.1.

### Step 3. Find the six rows

Press `Ctrl+G`, type `307`, press Enter. You are on the first row of big letters.
Lines 307 to 312 all start with `"${c}  ║${y}`. Line 306 and line 313 are the empty rows; do not touch them.

### Step 4. Replace lines 307 to 312

Select lines 307 to 312 (click line 307, hold Shift, click the end of line 312),
delete them, and paste exactly these six lines in their place:

```
        "${c}  ║${y}  ███╗   ██╗███████╗███╗   ███╗███████╗███████╗ ██╗ ██╗ ███████╗  ${c}║${r}"
        "${c}  ║${y}  ████╗  ██║██╔════╝████╗ ████║██╔════╝██╔════╝ ██║ ██║ ██╔════╝  ${c}║${r}"
        "${c}  ║${y}  ██╔██╗ ██║█████╗  ██╔████╔██║█████╗  ███████╗ ██║ ██║ ███████╗  ${c}║${r}"
        "${c}  ║${y}  ██║╚██╗██║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║ ██║ ██║ ╚════██║  ${c}║${r}"
        "${c}  ║${y}  ██║ ╚████║███████╗██║ ╚═╝ ██║███████╗███████║ ██║ ██║ ███████║  ${c}║${r}"
        "${c}  ║${y}  ╚═╝  ╚═══╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝ ╚═╝ ╚═╝ ╚══════╝  ${c}║${r}"
```

Rules while pasting:
- Each line starts with 8 spaces, then `"`.
- Keep the 2 spaces at the end of each row, before `${c}║${r}"`. They keep the right edge straight.
- Do not change any other line of the function.

Save with `Ctrl+S`. Check again that the corner still says **UTF-8 with BOM**.

### Step 5. Check the width and the look

Run this in PowerShell from the repo folder. It prints 10 numbers (lines 306 to 315),
and every one must be **66**:

```powershell
Get-Content .\NemesIIS_Hunter.ps1 -Encoding UTF8 | Select-Object -Index (305..314) | ForEach-Object { $b = ($_ -split '║', 2)[1]; $b = $b.Substring(0, $b.LastIndexOf('${c}║')) -replace '\$\{[yr]\}', ''; $b.Length }
```

Then look at it for real:

```powershell
.\NemesIIS_Hunter.ps1 -Path .\sample
```

The banner is the first thing it prints (it is called at line 380), so you do not need real evidence.
Read the letters: N E M E S I I S. Stop the run with `Ctrl+C` once you have seen the banner.
If a row sticks out on the right, a space was lost or added in step 4: redo step 4.

### Step 6. Rebuild the installer (required)

`Install_NemesIIS_Hunter.ps1` carries a packed copy of the script and its SHA-256.
After step 4 that copy is old, and the old hash no longer fits the script.
Run this from the repo folder. It packs the new script, and writes the new copy and hash
into the installer:

```powershell
$raw = [IO.File]::ReadAllBytes("$PWD\NemesIIS_Hunter.ps1")
$ms = New-Object IO.MemoryStream
$gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
$gz.Write($raw, 0, $raw.Length); $gz.Dispose()
$b64 = [Convert]::ToBase64String($ms.ToArray(), 'InsertLineBreaks') -replace "`r`n", "`n"
$hash = (Get-FileHash .\NemesIIS_Hunter.ps1 -Algorithm SHA256).Hash
$inst = [IO.File]::ReadAllText("$PWD\Install_NemesIIS_Hunter.ps1")
$inst = [regex]::Replace($inst, "(?s)(\`$PayloadB64 = @'\r?\n).*?(\r?\n'@)", { param($m) $m.Groups[1].Value + $b64 + $m.Groups[2].Value })
$inst = [regex]::Replace($inst, "(\`$ExpectedSHA256 = ')[0-9A-F]{64}(')", { param($m) $m.Groups[1].Value + $hash + $m.Groups[2].Value })
[IO.File]::WriteAllText("$PWD\Install_NemesIIS_Hunter.ps1", $inst, (New-Object Text.UTF8Encoding($false)))
"New hash: $hash"
```

Paste the whole block at once. It prints `New hash:` and a 64-character code; the hash must be
**different** from the old one (`345726...574C`). If it is the same, step 4 was not saved.
(This block was tested on a copy of the repo: the installer it writes installs and passes its own hash check.)

### Step 7. Test the installer

```powershell
.\Install_NemesIIS_Hunter.ps1 -Destination "$env:TEMP\nemesiis_test"
(Get-FileHash "$env:TEMP\nemesiis_test\NemesIIS_Hunter.ps1").Hash -eq (Get-FileHash .\NemesIIS_Hunter.ps1).Hash
```

You must see `[+] Hash OK` and then `True`. If you see `Hash mismatch`, redo step 6.

### Step 8. Run the tests

```powershell
.\tests\Test-NemesIIS_Hunter.ps1
```

They must pass as before. (No test looks at the banner, so a failure here means
something else was changed by mistake: run `git diff` and look.)

### Step 9. Commit

```powershell
git diff --stat
```

Only two files may be listed: `NemesIIS_Hunter.ps1` (6 lines changed) and
`Install_NemesIIS_Hunter.ps1`. Then:

```powershell
git add NemesIIS_Hunter.ps1 Install_NemesIIS_Hunter.ps1
git commit -m "fix: redraw banner letters - last S was an E, first S and N misaligned"
```

## 4. Mistakes to avoid

| Mistake | What happens | How to avoid |
|---|---|---|
| Saving without the BOM | PowerShell 5.1 shows the banner as junk like `â–ˆ` | Step 2 and the end of step 4 |
| Losing the 2 trailing spaces | The right `║` moves left on that row | Step 5 width check |
| Forgetting step 6 | The installer refuses to install: "Hash mismatch" | Steps 6 and 7 |
| Editing lines 306 or 313 | Empty rows break | Only touch 307 to 312 |
| Using Notepad | May change the encoding or line endings | Use VS Code |

## 5. Small side note (separate change, not part of this fix)

Line 140 of the script says "Keep this file pure ASCII". That is no longer true since the
banner was added: the real rule is "keep it UTF-8 with BOM". It is worth fixing that comment
in the same branch, as a one-line change, so nobody "cleans" the banner away later.
