"""Live smoke test: starts the REAL server in a subprocess and drives it over HTTP.
Run:  python scripts/smoke_check.py      (uses a temporary database, port 5057)"""
import http.cookiejar, json, os, re, subprocess, sys, tempfile, time, urllib.parse, urllib.request, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 5057
BASE = f"http://127.0.0.1:{PORT}"
tmp = tempfile.mkdtemp()
env = {**os.environ, "MAILSENTRY_PORT": str(PORT), "MAILSENTRY_DB": "", "MAILSENTRY_SECRET_KEY": "smoke"}
code = ("import sys,os; sys.path.insert(0,%r); from app import create_app; "
        "create_app({'DB_PATH': %r, 'START_MONITOR': False}).run(host='127.0.0.1', port=%d)") % (str(ROOT), os.path.join(tmp, "smoke.db"), PORT)
srv = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
checks = []


def check(name, cond):
    checks.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


def get(path):
    return op.open(BASE + path, timeout=10)


def post(path, fields, files=None):
    if files:
        b = uuid.uuid4().hex
        body = b""
        for k, v in fields.items():
            body += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        for k, (fn, data) in files.items():
            body += f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: message/rfc822\r\n\r\n'.encode() + data + b"\r\n"
        body += f"--{b}--\r\n".encode()
        req = urllib.request.Request(BASE + path, body, {"Content-Type": f"multipart/form-data; boundary={b}"})
    else:
        req = urllib.request.Request(BASE + path, urllib.parse.urlencode(fields).encode())
    return op.open(req, timeout=10)


try:
    for _ in range(40):
        try:
            get("/"); break
        except Exception:
            time.sleep(0.25)
    else:
        sys.exit("server did not start")
    page = get("/analyse").read().decode()
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page).group(1)
    for p in ("/", "/inbox", "/analyse", "/alerts", "/cases", "/iocs", "/reports", "/mailbox", "/settings"):
        check(f"GET {p} -> 200", get(p).status == 200)
    r = post("/analyse", {"csrf_token": tok}, {"eml_file": ("p1.eml", (ROOT / "samples/phish_01_credential_harvest.eml").read_bytes())})
    check("upload sample -> analysis page", "/email/" in r.url)
    html = r.read().decode()
    eid = int(r.url.rsplit("/", 1)[1])
    check("analysis shows Critical + score 100", "Critical" in html and ">100<" in html.replace("<small>", "<"))
    check("evidence shown", "Sender / Reply-To mismatch" in html and "Link text does not match" in html)
    check("IOCs defanged in page", "hxxp[://]203[.]0[.]113[.]45" in html and "http://203.0.113.45" not in html)
    check("auto-created case", "Open CASE-0001" in html)
    cid = 1
    post(f"/case/{cid}/note", {"csrf_token": tok, "note": "Smoke test note"})
    post(f"/case/{cid}/status", {"csrf_token": tok, "status": "Closed"})
    post(f"/case/{cid}/status", {"csrf_token": tok, "status": "Open"})
    cp = get(f"/case/{cid}").read().decode()
    check("note + history + reopen recorded", "Smoke test note" in cp and "Reopened" in cp)
    rep = get(f"/reports/email/{eid}.json")
    j = json.loads(rep.read())
    check("JSON report download", "attachment" in rep.headers["Content-Disposition"] and j["case"]["case_id"] == "CASE-0001" and j["risk"]["severity"] == "Critical")
    rh = get(f"/reports/email/{eid}.html")
    h = rh.read().decode()
    check("HTML report download", "Smoke test note" in h and "203[.]0[.]113[.]45" in h)
    s = json.loads(get("/api/stats").read())["stats"]
    check("stats real", s["total"] == 1 and s["high_critical"] == 1)
    try:
        urllib.request.urlopen(urllib.request.Request(BASE + "/analyse", urllib.parse.urlencode({"raw_email": "From: a@b\n\nx"}).encode()))
        check("CSRF blocks tokenless POST", False)
    except urllib.error.HTTPError as e:
        check("CSRF blocks tokenless POST", e.code == 400)
    check("CSP header present", "script-src 'self'" in get("/").headers["Content-Security-Policy"])
finally:
    srv.terminate()
failed = [n for n, ok in checks if not ok]
print(f"\n{len(checks) - len(failed)}/{len(checks)} smoke checks passed")
sys.exit(1 if failed else 0)
