# Plan: show the NemesIIS Hunter banner at the top of the README

Status: plan only. Nothing is built yet. Branch: `docs/readme-banner`.

## 1. Goal

When someone opens the GitHub page, the first thing they see is the same banner the tool
prints in PowerShell: the box, **NEMESIIS** in big yellow letters, and
`H U N T E R  -  CVE-2026-142748  -  v4.0`. It should look right in light mode, dark mode,
on a phone, and it should not drift away from the real banner when the script changes.

## 2. The three ways to do it, and the choice

| Way | How it looks on GitHub | Problems | Verdict |
|---|---|---|---|
| A. Paste the art in a ```` ``` ```` code block | Grey box, no colours. Gaps between the rows of `█`, because GitHub adds line spacing. On a phone the 70-character lines scroll sideways | Looks broken-ish, no colours, the non-ASCII characters live in the README | No |
| B. Screenshot (PNG) | Exactly like the terminal | Blurry when zoomed, binary file in git, must be re-shot by hand on every change, not readable by screen readers | No |
| C. **SVG picture drawn from the real banner rows** | Sharp at any size, same colours as the terminal, own dark background so it looks the same in light and dark mode | Needs a small script to make it | **Yes** |

**Choice: C.** It matches the other pictures in `docs/` (all SVG), stays sharp, and can be
remade in one command whenever the banner changes.

### Why not just put the characters in the SVG as text?

GitHub shows an SVG as a picture (`<img>`), and a picture cannot use the reader's fonts
reliably. If the viewer's monospace font draws `█` or `╗` a bit wider or narrower, the letters
fall apart (the same problem we just fixed in the terminal). So the script draws **shapes**,
not characters:

- every `█` becomes a filled square cell;
- every shadow character (`╔ ╗ ╚ ╝ ═ ║`) becomes two thin lines in its cell, the way a
  terminal draws double lines;
- only the plain subtitle line is real text.

This way the picture is pixel-exact on every computer, and there is no font to worry about.

## 3. What will be made

| File | New or changed | What it is |
|---|---|---|
| `tools/New-BannerSvg.ps1` | New | Reads the 6 letter rows from `NemesIIS_Hunter.ps1` and writes `docs/banner.svg` |
| `docs/banner.svg` | New | The picture |
| `README.md` | Changed (about 3 lines) | Shows the picture at the top |
| `docs/EXPLANATION.md` | Changed (1-2 lines, section 16) | Says how to remake the picture after a banner change |

**Not touched:** `NemesIIS_Hunter.ps1` and `Install_NemesIIS_Hunter.ps1`. Because the script does not
change, its SHA-256 does not change, and the installer does **not** need a rebuild.

## 4. How the SVG script works (`tools/New-BannerSvg.ps1`)

Plain Windows PowerShell 5.1, no modules, no internet. About 60 lines.

1. **Read the rows from the script, do not copy them.** Open `NemesIIS_Hunter.ps1` as UTF-8,
   find the function `Show-NemesIISBanner`, and take the lines that contain `${y}` (the yellow
   rows: exactly 6). Strip the colour codes `${c}`, `${y}`, `${r}` and the box borders, leaving
   the 66-character inner row. Stop with a clear error if it does not find exactly 6 rows of
   66 characters, so a broken banner can never produce a broken picture quietly.
2. **Grid.** One character = one cell, 10 units wide and 20 high (a terminal cell is about
   1:2). The full banner is 70 columns by 12 rows (border, empty row, 6 letter rows, empty
   row, subtitle, empty row, border), so the picture is about 700 x 240 units plus a margin.
3. **Draw** with these colours, taken from the PowerShell console the banner was designed for:

   | Part | Colour | Source |
   |---|---|---|
   | Background | `#012456` (PowerShell blue), rounded corners | The console in the screenshot |
   | Box border | `#3bd6f5` (bright cyan) | `ESC[96m` |
   | `█` cells | `#ffe14d` (bright yellow) | `ESC[93m` |
   | Shadow lines | `#b8a22e` (darker yellow) | so the 3D shadow reads as shadow |
   | Subtitle | `#e6edf3` (near white), monospace | `ESC[0m` |

   Adjacent `█` squares touch with no gap, so the letters are solid. The border is drawn as
   one double-line rectangle, not character by character.
4. **Accessibility.** The SVG gets `role="img"`, a `<title>` ("NemesIIS Hunter") and a
   `<desc>` ("Banner: NEMESIIS in large yellow block letters inside a cyan box, with HUNTER,
   CVE-2026-142748 and v4.0 below"), like the other SVGs in `docs/`.
5. **Output is plain ASCII.** The bullet `•` is written as `&#8226;`, so the SVG file has no
   special characters at all. Line endings LF.
6. **Same input, same output.** No dates or random IDs in the file, so running it twice gives
   the identical file and git shows no change.

How to run it (from the repo folder):

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\New-BannerSvg.ps1
```

It prints `Wrote docs\banner.svg (6 rows checked)`.

## 5. Where it goes in the README

At the very top, before the title. The `# NemesIIS Hunter` heading **stays** (GitHub uses it for
the page title and the anchor, and screen readers need it). The warning stays directly
under the title, so it keeps its place:

```html
<p align="center">
  <img src="docs/banner.svg" alt="NemesIIS Hunter - CVE-2026-142748 - v4.0" width="720">
</p>

# NemesIIS Hunter

> **Still Under TEST** ...
```

- `width="720"` keeps it close to its real size on a big screen; on a phone GitHub shrinks it
  to fit (an SVG stays sharp when shrunk).
- No light/dark `<picture>` switch is needed: the banner has its own dark background.

## 6. Step by step (for whoever builds it)

1. Check you are on the branch: `git branch --show-current` must say `docs/readme-banner`.
2. Create `tools/New-BannerSvg.ps1` as described in section 4.
3. Run it. It must print `6 rows checked` and create `docs/banner.svg`.
4. Run it again and check `git status`: `docs/banner.svg` must not change the second time.
5. Open `docs/banner.svg` in a browser. Compare it with the terminal banner
   (`.\NemesIIS_Hunter.ps1 -Path <empty folder>`, stop it after the banner): same letters,
   both S letters the same shape, straight edges.
6. Check it is ASCII: `Select-String -Path docs\banner.svg -Pattern '[^\x00-\x7F]'` must find nothing.
7. Add the 3 README lines from section 5.
8. Add one line to `docs/EXPLANATION.md` section 16: "After changing the banner, run
   `tools\New-BannerSvg.ps1` to remake `docs/banner.svg` for the README."
9. Run the tests: `.\tests\Test-NemesIIS_Hunter.ps1` must still say `All checks passed`
   (nothing they test changed, this is only a safety check).
10. `git diff --stat` must list only the 4 files of section 3. `NemesIIS_Hunter.ps1` must not be
    in the list.
11. Commit, push the branch, and look at the README on GitHub on the branch page, in light
    mode, dark mode and a narrow window, before merging.

## 7. Things to watch

| Risk | What would happen | Guard |
|---|---|---|
| Someone edits the banner later and forgets the picture | README shows the old banner | Line in EXPLANATION section 16; optional later: a test that runs the script and fails if `docs/banner.svg` changes |
| The script reads the wrong lines | A garbled picture | It refuses to write unless it finds exactly 6 rows of 66 characters |
| Picture too wide on small screens | Sideways scroll | SVG with `viewBox` and `width` only, so GitHub scales it down |
| Colours look different from someone's own terminal theme | Not identical to every terminal | Fine: the picture shows the default PowerShell console look |
| The `.ps1` file gets re-saved by accident while building | Hash changes, installer breaks | Step 10 checks that `NemesIIS_Hunter.ps1` is not changed |

## 8. Left out on purpose

- No animation (a typing or glowing effect): it distracts and some viewers block it.
- No second banner for light mode: one dark banner reads fine on both.
- No change to the banner in the tool itself.
