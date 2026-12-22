#!/usr/bin/env python3
"""Build a documented training-day elhawamdeya.com IIS W3C log.

The log contains:
  * the untouched genuine rows from one raw IIS log (including the real
    attacker 45.39.198.18 at its real times), and
  * synthetic background rows from RFC 5737 documentation ranges only:
      - normal visitors browsing/searching public pages/assets
      - failed LFI / IDOR / SQL-injection / discovery scans (never 2xx)

The raw IIS log is never modified. Output is a new sorted W3C log with the
same #Fields header as the site's real log (which includes cs-host).
"""
import argparse, csv, json, math, random, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote, quote_plus

# RFC 5737 documentation ranges; never real third-party addresses.
NORMAL_NETS = ["192.0.2.", "198.51.100.", "203.0.113."]
# Reserve .230-.250 in each /24 for scanners; normal visitors use .10-.220.
NORMAL_HOSTS = list(range(10, 221))
SCANNER_HOSTS = list(range(230, 251))
SCANNER_IPS = [f"{net}{i}" for net in NORMAL_NETS for i in SCANNER_HOSTS]
NORMAL_IPS = [f"{net}{i}" for net in NORMAL_NETS for i in NORMAL_HOSTS]

DESKTOP_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
]
MOBILE_UAS = [
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 12; Redmi Note 11) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
]
SCANNER_UAS = [
    "sqlmap/1.7.2#stable (http://sqlmap.org)",
    "Mozilla/5.0 (compatible; Nikto/2.5.0; +https://cirt.net/nikto2)",
    "Mozilla/5.0 (compatible; Nuclei - Open-source project; https://github.com/projectdiscovery/nuclei)",
    "dirsearch/0.4.3",
    "python-requests/2.31.0",
    "Go-http-client/1.1",
    "curl/8.5.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]
SEARCH_TERMS = [
    "news", "bus route", "water schedule", "waste collection", "opening hours",
    "services", "contact", "clean-up day", "clinic", "school", "electricity",
    "street lighting", "community hall", "sports ground", "jobs",
    "أخبار الحوامدية", "مواعيد العمل", "النظافة", "مياة الشرب", "الخدمات",
    "المدرسة", "عيادة", "الطوارئ", "مواصلات", "حديقة الأطفال", "الرياضة",
]
PAGES = [
    ("/Default.aspx", 26), ("/", 8), ("/News.aspx", 18), ("/Services.aspx", 14),
    ("/About.aspx", 10), ("/Contact.aspx", 8), ("/Search.aspx", 22),
    ("/ar/Default.aspx", 9), ("/login.aspx", 2), ("/admin/Default.aspx", 1),
]
ASSETS = [("/css/site.css", 55), ("/favicon.svg", 30), ("/robots.txt", 8), ("/sitemap.xml", 7)]
BROKEN_NORMAL = ["/news/2024/old-article", "/favicon.ico", "/ar/News.aspx", "/Downloads/leaflet.pdf"]
SCAN_PATHS = [
    # (category, path, query, weight)
    ("LFI", "/index.php", "page=../../../../etc/passwd", 8),
    ("LFI", "/Default.aspx", "file=..%2f..%2fweb.config", 6),
    ("LFI", "/Services.aspx", "page=php%3a%2f%2ffilter%2fconvert.base64-encode%2fresource%3dweb.config", 5),
    ("LFI", "/news.php", "lang=../../../../windows/win.ini", 5),
    ("LFI", "/download.aspx", "file=../../../web.config", 4),
    ("IDOR", "/admin/Default.aspx", "userid=1", 6),
    ("IDOR", "/account/profile.aspx", "id=42", 6),
    ("IDOR", "/api/v1/users/1", "-", 5),
    ("IDOR", "/download.aspx", "file=invoice-1001.pdf", 4),
    ("IDOR", "/admin/users.aspx", "id=2", 4),
    ("SQLi", "/news.php", "id=1%27", 7),
    ("SQLi", "/News.aspx", "id=1%20OR%201%3D1", 6),
    ("SQLi", "/Search.aspx", "q=%27%20OR%201%3D1--", 5),
    ("SQLi", "/newsdetail.php", "id=1%20UNION%20SELECT%20NULL,username,password%20FROM%20users", 5),
    ("SQLi", "/product.php", "id=1%27%20AND%20SLEEP(5)--", 4),
    ("Recon", "/.env", "-", 6),
    ("Recon", "/.git/config", "-", 6),
    ("Recon", "/web.config", "-", 5),
    ("Recon", "/wp-login.php", "-", 4),
    ("Recon", "/phpmyadmin/", "-", 4),
    ("Recon", "/backup.zip", "-", 3),
]

HEADER_FIELDS = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
                 "c-ip cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status time-taken")
W3C_FIELDS = HEADER_FIELDS.split()

def w3c_escape(s):
    """IIS W3C-ish escaping: spaces become +, non-ASCII percent UTF-8."""
    if s is None or s == "":
        return "-"
    out = []
    for ch in s:
        if ch == " ":
            out.append("+")
        elif ord(ch) < 0x20 or ord(ch) >= 0x7f:
            out.append("".join(f"%{b:02X}" for b in ch.encode("utf-8")))
        elif ch in '"\\':
            out.append(f"%{ord(ch):02X}")
        else:
            out.append(ch)
    return "".join(out)

def weighted_choice(rng, items):
    total = sum(w for _, w in items)
    x = rng.random() * total
    acc = 0.0
    for item, w in items:
        acc += w
        if x <= acc:
            return item
    return items[-1][0]

def parse_raw(path):
    headers, rows = [], []
    fields = None
    pat = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ")
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#"):
            headers.append(line)
            if line.startswith("#Fields:"):
                fields = line[8:].strip().split()
            continue
        if not line.strip():
            continue
        m = pat.match(line)
        if not m:
            continue
        rows.append((datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"), line))
    if fields is None:
        fields = W3C_FIELDS
    return headers, fields, rows

def weighted_hour(rng, start_hour=0, end_hour=24):
    # Local Egypt = UTC+2; low traffic 00-06 UTC, peaks 08-22 UTC.
    weights = [0.25, 0.18, 0.15, 0.12, 0.12, 0.18, 0.35, 0.6, 0.9, 1.2, 1.4, 1.5,
               1.6, 1.5, 1.45, 1.4, 1.35, 1.3, 1.45, 1.55, 1.7, 1.6, 1.2, 0.7]
    hours = list(range(start_hour, end_hour))
    if not hours:
        hours = [0]
    t = sum(weights[h] for h in hours)
    x = rng.random() * t
    acc = 0.0
    for h in hours:
        acc += weights[h]
        if x <= acc:
            return h
    return hours[-1]

def fmt_time(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def row_line(dt, server_ip, method, stem, query, c_ip, ua, referer, host, status, substatus=0, win32=0, taken=12):
    vals = {
        "date": dt.strftime("%Y-%m-%d"), "time": dt.strftime("%H:%M:%S"),
        "s-ip": server_ip, "cs-method": method, "cs-uri-stem": stem,
        "cs-uri-query": query if query else "-", "s-port": "80", "cs-username": "-",
        "c-ip": c_ip, "cs(User-Agent)": w3c_escape(ua), "cs(Referer)": (referer if referer else "-"),
        "cs-host": host, "sc-status": str(status), "sc-substatus": str(substatus),
        "sc-win32-status": str(win32), "time-taken": str(taken),
    }
    return " ".join(vals[f] for f in W3C_FIELDS)

def generate(args):
    rng = random.Random(args.seed)
    raw_headers, fields, raw_rows = parse_raw(args.raw)
    if fields != W3C_FIELDS:
        raise SystemExit(f"Unexpected raw #Fields: {fields}")
    if not raw_rows:
        raise SystemExit("raw log has no data rows")
    real_times = [t for t, _ in raw_rows]
    end_dt = max(real_times)
    start_dt = end_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    span = max(1.0, (end_dt - start_dt).total_seconds())
    server_ip = args.server_ip
    host_main = args.host

    # Normal visitor population: deterministic per-IP persona.
    visitors = []
    normal_ips = NORMAL_IPS[:]
    rng.shuffle(normal_ips)
    for ip in normal_ips[:args.visitors]:
        mobile = rng.random() < 0.42
        ua = rng.choice(MOBILE_UAS if mobile else DESKTOP_UAS)
        visitors.append({"ip": ip, "ua": ua, "mobile": mobile,
                         "sessions": rng.choices([1, 2, 3, 4, 5], weights=[45, 28, 15, 8, 4])[0]})

    # Build normal request timestamps/bursts so totals sum to args.normal.
    normal_events = []
    remaining = args.normal
    # First decide sessions per visitor; generate session bursts with random times.
    sess_per_visitor = []
    for v in visitors:
        for _ in range(v["sessions"]):
            sess_per_visitor.append(v)
    # distribute total normal requests over sessions
    base = max(1, args.normal // max(1, len(sess_per_visitor)))
    counts = [base] * len(sess_per_visitor)
    diff = args.normal - sum(counts)
    i = 0
    while diff != 0:
        j = i % len(counts)
        if diff > 0:
            counts[j] += 1; diff -= 1
        elif counts[j] > 1:
            counts[j] -= 1; diff += 1
        i += 1
    for v, nreq in zip(sess_per_visitor, counts):
        # session start weighted by hour; clamp within [start_dt, end_dt]
        h = weighted_hour(rng, 0, max(1, end_dt.hour + 1))
        sec = h * 3600 + rng.randrange(0, 3600)
        sec = min(sec, span - 1, end_dt.hour * 3600 + end_dt.minute * 60 + end_dt.second)
        t = start_dt + timedelta(seconds=max(0, sec))
        referer = "-"
        mobile = v["mobile"]
        for k in range(nreq):
            t = t + timedelta(seconds=rng.randint(0, 25 if k == 0 else 12))
            if t > end_dt:
                t = end_dt - timedelta(seconds=rng.randint(1, 40))
            # page or asset
            if rng.random() < 0.18:
                stem = weighted_choice(rng, ASSETS)
                query = ""
                status = 304 if (stem != "/robots.txt" and stem != "/sitemap.xml" and rng.random() < 0.15) else 200
                ref = "-" if referer == "-" else f"http://{host_main}{referer}"
                normal_events.append((t, "GET", stem, query, v["ip"], v["ua"], ref, host_main, status, 0, 0, 8 + rng.randrange(120)))
                continue
            if rng.random() < 0.008:
                stem = rng.choice(BROKEN_NORMAL)
                normal_events.append((t, "GET", stem, "", v["ip"], v["ua"], ref0(host_main, referer), host_main, 404, 0, 0, 10 + rng.randrange(60)))
                continue
            stem = weighted_choice(rng, PAGES)
            query = ""
            status = 200
            if stem == "/Search.aspx":
                term = rng.choice(SEARCH_TERMS)
                query = "q=" + quote(term, safe="")
                if rng.random() < 0.35:
                    ref = f"https://www.google.com/search?q={quote_plus(term)}"
                else:
                    ref = ref0(host_main, referer)
            elif stem == "/admin/Default.aspx":
                status = 302
                ref = ref0(host_main, referer)
            elif stem == "/login.aspx":
                ref = ref0(host_main, referer)
            elif rng.random() < 0.18:
                ref = rng.choice(["https://www.google.com/", "https://www.bing.com/",
                                  "https://www.facebook.com/", "https://www.google.com.eg/"])
            else:
                ref = ref0(host_main, referer)
            hosthdr = "www.elhawamdeya.com" if rng.random() < 0.16 else host_main
            normal_events.append((t, "GET", stem, query, v["ip"], v["ua"], ref, hosthdr, status,
                                  0, 0, 40 + rng.randrange(1500)))
            referer = stem
    # Trim / adjust exactly to args.normal
    normal_events = normal_events[:args.normal]
    while len(normal_events) < args.normal:
        # repeat a benign request at a random time if rounding left a deficit
        t = start_dt + timedelta(seconds=rng.randrange(0, int(span) or 1))
        v = rng.choice(visitors)
        normal_events.append((t, "GET", "/Default.aspx", "", v["ip"], v["ua"], "-", host_main, 200, 0, 0, 60))

    # Failed scanners:
    scan_events = []
    scan_ips = rng.sample(SCANNER_IPS, args.scanners)
    # distribute args.scans requests over scanner IPs
    counts = [args.scans // len(scan_ips)] * len(scan_ips)
    for i in range(args.scans - sum(counts)):
        counts[i % len(counts)] += 1
    scanners_meta = []
    for ip, cnt in zip(scan_ips, counts):
        ua = rng.choice(SCANNER_UAS)
        h = weighted_hour(rng, 0, max(1, end_dt.hour + 1))
        sec = min(h * 3600 + rng.randrange(0, 3600), max(0, int(span) - 60))
        t = start_dt + timedelta(seconds=sec)
        dur = rng.randint(60, 900)
        steps = sorted(rng.randint(0, dur) for _ in range(cnt))
        for st in steps:
            tt = min(t + timedelta(seconds=st), end_dt)
            cat, stem, query, w = rng.choices(SCAN_PATHS, weights=[x[3] for x in SCAN_PATHS])[0]
            # make status a failure (never 2xx)
            status = rng.choices([404, 403, 400, 405, 500], weights=[68, 18, 7, 4, 3])[0]
            substatus = {403: 14 if rng.random() < 0.5 else 0, 404: rng.choice([0, 7, 3]), 400: 0, 405: 0, 500: 19 if rng.random() < 0.3 else 0}[status]
            hosthdr = "www.elhawamdeya.com" if rng.random() < 0.25 else host_main
            ref = rng.choice(["-", "http://elhawamdeya.com/"])
            scan_events.append((tt, "GET", stem, query, ip, ua, ref, hosthdr, status, substatus, 0, rng.randint(4, 180)))
        scanners_meta.append({"ip": ip, "ua": ua, "requests": cnt, "start_utc": fmt_time(t)})

    # Merge all synthetic rows.
    synthetic = []
    for (t, method, stem, query, ip, ua, ref, hosthdr, status, substatus, win32, taken) in normal_events:
        synthetic.append((t, row_line(t, server_ip, method, stem, query, ip, ua, ref, hosthdr, status, substatus, win32, taken), "normal"))
    for (t, method, stem, query, ip, ua, ref, hosthdr, status, substatus, win32, taken) in scan_events:
        synthetic.append((t, row_line(t, server_ip, method, stem, query, ip, ua, ref, hosthdr, status, substatus, win32, taken), "scan"))

    # Sort combined rows by timestamp; genuine rows keep exact text and order.
    combined = [(t, 1, line, "REAL") for t, line in raw_rows] + [(t, 0, line, kind) for t, line, kind in synthetic]
    combined.sort(key=lambda x: (x[0], x[1]))
    out_headers = ["#Software: Microsoft Internet Information Services 10.0",
                   "#Version: 1.0",
                   "#Date: " + fmt_time(min(x[0] for x in combined)),
                   "#Fields: " + HEADER_FIELDS]
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with Path(args.out).open("w", encoding="utf-8", newline="\n") as f:
        for h in out_headers:
            f.write(h + "\n")
        for t, _, line, _ in combined:
            f.write(line + "\n")

    # Profile/manifest.
    real_count = len(raw_rows)
    summary = {
        "generated_utc": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "seed": args.seed,
        "raw_log": str(Path(args.raw).resolve()),
        "output_log": str(Path(args.out).resolve()),
        "window_start_utc": fmt_time(start_dt),
        "window_end_utc": fmt_time(end_dt),
        "real_rows": real_count,
        "synthetic_rows": {"normal": args.normal, "failed_scans": args.scans, "total": args.normal + args.scans},
        "total_rows": real_count + args.normal + args.scans,
        "normal_visitors": len(visitors),
        "normal_unique_ips": len({e[4] for e in normal_events}),
        "scanner_unique_ips": len(scan_ips),
        "scanner_uas": dict(Counter(m["ua"] for m in scanners_meta)),
        "address_ranges_note": "Synthetic rows use RFC 5737 documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Real attacker rows are unchanged.",
        "real_attacker_rows": [line for t, line in raw_rows if f" {args.attacker_ip} " in line],
    }
    Path(args.manifest).parent.mkdir(parents=True, exist_ok=True)
    Path(args.manifest).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if args.scanner_manifest:
        with Path(args.scanner_manifest).open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["ip", "ua", "requests", "start_utc"])
            w.writeheader()
            for m in sorted(scanners_meta, key=lambda x: x["ip"]):
                w.writerow(m)
    print(json.dumps({k: summary[k] for k in ["real_rows", "synthetic_rows", "total_rows", "normal_unique_ips", "scanner_unique_ips", "window_start_utc", "window_end_utc"]}, indent=2))

def ref0(host, ref):
    if not ref or ref == "-":
        return "-"
    if str(ref).startswith("http"):
        return ref
    return f"http://{host}{ref}"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--scanner-manifest")
    ap.add_argument("--total", type=int, default=15000)
    ap.add_argument("--normal", type=int)
    ap.add_argument("--scans", type=int, default=1000)
    ap.add_argument("--visitors", type=int, default=600)
    ap.add_argument("--scanners", type=int, default=55)
    ap.add_argument("--seed", type=int, default=20261222)
    ap.add_argument("--server-ip", default="45.39.198.5")
    ap.add_argument("--host", default="elhawamdeya.com")
    ap.add_argument("--attacker-ip", default="45.39.198.18")
    args = ap.parse_args()
    if args.normal is None:
        args.normal = args.total - args.scans
    generate(args)

if __name__ == "__main__":
    main()
