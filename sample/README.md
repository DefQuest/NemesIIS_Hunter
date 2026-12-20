# Sample output

Results of NemesIIS Hunter on a small made-up case from the tests. Server, account and times are invented, and the IP addresses are [documentation addresses](https://www.rfc-editor.org/rfc/rfc5737). Folder paths were shortened to `D:\sample`; nothing else was changed.

Start with `Summary.txt`. Then follow step 2 in `Timeline.csv`: a web request, the command it ran, and the `whoami` that came back as SYSTEM.

This case has no `$MFT`, `$J` or Amcache, so there is no `File_History.csv` and no SHA1.

`Unmatched_Requests.csv` holds the two requests that never became a step in the attack: one
that HTTP.sys refused (a `400` from `httperr1.log`) and one suspicious probe at a page that
was never compiled (`404`, no `.compiled` file).

`Attack_Timeline.html` is the interactive graph of the same case (generated with v4.1). Download it and open it in a browser; it works offline and loads nothing from the internet. Try the Manager view, the presets, the **Unmatched requests** tab (the two requests above), and Print / PDF.

For a bigger case with three attackers, lateral movement and exfiltration, see `full-chain\`: its `README.md` says what to open first, and `Summary.txt` and `Attack_Timeline.html` there are the v4.2 output of `tests\Scenarios\FullChain.psd1`, including the extended chain (local user, BITS, web shell, firewall off, a week of older IIS logs).
