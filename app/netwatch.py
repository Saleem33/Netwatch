#!/usr/bin/env python3
"""
NetWatch - local suspicious-traffic viewer for Windows (also runs on Linux/macOS).

Watches every network connection on this PC, maps it to the owning process,
scores it with simple heuristics and shows a live graph at http://127.0.0.1:8765

Run:  pip install psutil    then    python netwatch.py
Tip:  run from an Administrator terminal to see the executable path of ALL processes.

Optional: set ABUSEIPDB_KEY=<your free key> to also check remote IPs against AbuseIPDB.
This tool only READS connection tables. It does not capture packet contents,
the dashboard listens on 127.0.0.1 only, and alerts are logged to
%LOCALAPPDATA%/NetWatch/alerts.jsonl (set NETWATCH_LOG_DIR to change).
"""
import ipaddress
import json
import os
import platform
import queue
import socket
import statistics
import subprocess  # nosec B404 - fixed argv, shell=False
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import psutil
except ImportError:
    sys.exit("Missing dependency. Run:  pip install psutil")

HOST, PORT = "127.0.0.1", 8765
VERSION = "1.0.0"
# Your website (https only). The Help & Support panel links to SITE_URL + "#contact" and "#get".
# Set DEFAULT_SITE_URL below (or the NETWATCH_SITE_URL environment variable). Leave empty until the site is live.
DEFAULT_SITE_URL = "https://netwatch-sa.netlify.app"   # your website; the Help & Support buttons open it
SITE_URL = (os.environ.get("NETWATCH_SITE_URL") or DEFAULT_SITE_URL).strip().rstrip("/")
if not SITE_URL.lower().startswith("https://"):
    SITE_URL = ""
POLL_SECONDS = 1.0
_BASE = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))


def _log_path():
    """Alert log lives in a per-user data folder, NOT next to the exe: the exe runs elevated, and a
    user-writable install folder would let another program redirect the log (symlink/junction attack)."""
    root = os.environ.get("NETWATCH_LOG_DIR")
    if not root:
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
        root = os.path.join(base, "NetWatch")
    try:
        os.makedirs(root, exist_ok=True)
    except OSError:
        root = _BASE
    return os.path.join(root, "alerts.jsonl")


LOG_FILE = _log_path()
LOG_MAX_BYTES = 5 * 1024 * 1024      # rotate to alerts.jsonl.1 above this size
CACHE_MAX = 5000                     # cap for every in-memory cache
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY", "")

# ----------------------------------------------------------------- heuristics
WINDIR = os.environ.get("SystemRoot", r"C:\Windows").lower()
SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe",
}
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "msbuild.exe", "installutil.exe",
}
RISKY_DIRS = ("\\temp\\", "\\downloads\\", "\\users\\public\\", "$recycle.bin", "\\windows\\temp\\")
COMMON_PORTS = {80, 443, 53, 853, 123, 143, 993, 110, 995, 25, 465, 587, 8080, 8443, 3478, 5228, 19302}
BAD_PORTS = {
    4444: "Metasploit default", 1337: "common backdoor port", 31337: "classic backdoor port",
    6667: "IRC (botnet C2)", 6697: "IRC/TLS (botnet C2)", 9001: "Tor relay", 9030: "Tor directory",
    9050: "Tor SOCKS", 9150: "Tor browser SOCKS", 3389: "RDP outbound", 445: "SMB to internet",
    139: "NetBIOS to internet", 23: "Telnet", 5900: "VNC", 5985: "WinRM", 5986: "WinRM/TLS", 2323: "Telnet alt",
}
ANY_ADDR = ("0.0.0.0", "::")  # noqa: S104  # nosec B104 - compared against, never bound
ACTIVE_OR_NONE = frozenset({"NONE", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT"})
NODE_CAP = 300
ACTIVE_STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT"}

# ----------------------------------------------------------------- shared state
lock = threading.Lock()
STATE_JSON = b"{}"                   # serialized once per poll, served to every request
last_view = [0.0]                    # last time the dashboard asked for data
dns_need = threading.Event()         # set when a new IP needs a DNS-cache refresh
dns_asked = set()
STATE = {"ts": 0, "total": 0, "nodes": [], "edges": [], "conns": [], "history": [], "error": ""}
history = deque(maxlen=300)
pid_cache = {}                       # pid -> info (incl. precomputed process flags)
starts = defaultdict(lambda: deque(maxlen=40))   # (procname, remote ip) -> connection start times
prev_keys = set()
rdns_cache, rdns_pending, dns_names = {}, set(), {}
rdns_q = queue.Queue()
abuse_cache, abuse_q = {}, queue.Queue()
logged = set()


def trim(d, limit=CACHE_MAX):
    """Keep a dict/set from growing forever on long runs (drops oldest entries)."""
    if len(d) <= limit:
        return
    if isinstance(d, dict):
        for k in list(d)[: len(d) - limit // 2]:
            d.pop(k, None)
    else:
        d.clear()


def write_log(entry):
    """Append one alert line; refuses symlinks/junction targets and rotates by size."""
    try:
        if os.path.islink(LOG_FILE):
            return
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > LOG_MAX_BYTES:
            os.replace(LOG_FILE, LOG_FILE + ".1")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(LOG_FILE, flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


_public_cache = {}


def is_public(ip):
    r = _public_cache.get(ip)
    if r is None:
        try:
            r = ipaddress.ip_address(ip.split("%")[0]).is_global
        except ValueError:
            r = False
        trim(_public_cache)
        _public_cache[ip] = r
    return r


PID_RECHECK = 60          # seconds before a cached pid is re-validated (guards against pid reuse)


def get_proc(pid, now):
    """Process info, cached per pid: avoids a psutil.Process() + create_time() call per connection per poll."""
    hit = pid_cache.get(pid)
    if hit is not None and now - hit["checked"] < PID_RECHECK:
        return hit
    try:
        p = psutil.Process(pid)
        ct = p.create_time()
        if hit is not None and hit["ct"] == ct:
            hit["checked"] = now
            return hit
        try:
            exe = p.exe() or ""
        except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
            exe = ""
        info = {"pid": pid, "name": p.name(), "exe": exe, "ct": ct, "checked": now}
        info["flags"] = tuple(process_flags(info))
        info["risky"] = any(d in exe.lower() for d in RISKY_DIRS)
        pid_cache[pid] = info
        return info
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return {"pid": pid, "name": f"pid {pid}", "exe": "", "flags": tuple(process_flags(
            {"name": f"pid {pid}", "exe": ""})), "risky": False}


def process_flags(info):
    """Reasons that depend only on the process."""
    out = []
    name, exe = info["name"].lower(), info["exe"].lower()
    if exe:
        if any(d in exe for d in RISKY_DIRS):
            out.append((30, "runs from Temp/Downloads/Public folder"))
        if name in SYSTEM_NAMES:
            ok = exe.startswith(WINDIR + "\\system32\\") or exe.startswith(WINDIR + "\\syswow64\\") or (
                name == "explorer.exe" and exe == WINDIR + "\\explorer.exe")
            if not ok and os.name == "nt":
                out.append((45, "system-process name but wrong location (masquerading?)"))
    elif os.name == "nt":
        out.append((3, "executable path not readable (run as Administrator)"))
    if name in LOLBINS:
        out.append((25, "script/living-off-the-land binary with network access"))
    return out


def rdns_worker():
    while True:
        ip = rdns_q.get()
        try:
            rdns_cache[ip] = socket.gethostbyaddr(ip)[0]
        except Exception:
            rdns_cache[ip] = ""
        trim(rdns_cache)
        rdns_pending.discard(ip)


def abuse_worker():
    while True:
        ip = abuse_q.get()
        try:
            req = urllib.request.Request(
                "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                headers={"Key": ABUSE_KEY, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310  # nosec B310 - fixed https URL
                abuse_cache[ip] = json.load(r)["data"]["abuseConfidenceScore"]
        except Exception:
            abuse_cache[ip] = -1
        trim(abuse_cache)
        time.sleep(1)


def dns_cache_worker():
    """Windows only: map IPs to the domain names this PC actually looked up (far better than reverse DNS)."""
    if os.name != "nt":
        return
    # absolute path: never let an elevated process search PATH / the exe folder for "powershell"
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(ps):
        return
    cmd = [ps, "-NoProfile", "-ExecutionPolicy", "Restrict", "-NonInteractive", "-Command",
           "Get-DnsClientCache | Where-Object { $_.Type -in 1,28 } | Select-Object Entry,Data | ConvertTo-Json -Compress"]
    while True:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=25, shell=False,  # noqa: S603
                                 creationflags=0x08000000).stdout  # nosec B603  # CREATE_NO_WINDOW
            data = json.loads(out) if out.strip() else []
            if isinstance(data, dict):
                data = [data]
            for d in data:
                if d.get("Data") and d.get("Entry"):
                    dns_names[str(d["Data"])] = str(d["Entry"])[:253]
            trim(dns_names)
        except Exception:  # noqa: S110  # nosec B110 - best effort, retried in 8 s
            pass
        dns_need.wait(timeout=90)      # refresh only when a new IP appeared (or every 90 s)
        dns_need.clear()
        time.sleep(8)                  # never more than one PowerShell start per 8 s


def resolve(ip):
    if ip in dns_names:
        return dns_names[ip]
    if ip in rdns_cache:
        return rdns_cache[ip]
    if ip not in dns_asked:
        trim(dns_asked)
        dns_asked.add(ip)
        dns_need.set()
    if ip not in rdns_pending and len(rdns_pending) < 200:
        rdns_pending.add(ip)
        rdns_q.put(ip)
    return None


def beacon_reason(pname, rip):
    dq = starts.get((pname, rip))
    if dq is None or len(dq) < 6:
        return None
    ts = list(dq)
    gaps = [b - a for a, b in zip(ts, ts[1:], strict=False)]
    mean = statistics.mean(gaps)
    if mean >= 5 and statistics.pstdev(gaps) / mean < 0.3:
        return f"regular reconnects every ~{mean:.0f}s (beaconing pattern)"
    return None


def is_admin():
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


ABOUT_JSON = json.dumps({
    "version": VERSION, "os": platform.platform(), "python": platform.python_version(),
    "frozen": bool(getattr(sys, "frozen", False)), "admin": is_admin(), "site": SITE_URL,
}).encode()


def publish():
    """Call with `lock` held: re-serialize STATE once, compactly."""
    global STATE_JSON
    STATE_JSON = json.dumps(STATE, separators=(",", ":")).encode()


def poll_once(first):
    global prev_keys
    now = time.time()
    try:
        raw = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        with lock:
            STATE["error"] = "Access denied reading connections - run the terminal as Administrator."
            publish()
        return
    keys, conns, pids_now, uniq = set(), [], set(), {}
    per_proc_remotes = defaultdict(set)
    for c in raw:
        pid = c.pid
        if not pid:
            continue
        if c.status == "LISTEN":
            # only listeners on all interfaces from a risky folder matter
            if c.laddr.ip not in ANY_ADDR:
                continue
            info = get_proc(pid, now)
            if not info["risky"]:
                continue
            pids_now.add(pid)
            reasons = list(info["flags"])
            reasons.append((25, f"listening on all interfaces (port {c.laddr.port}) from a risky folder"))
            rip, rport, rhost = "(listening)", c.laddr.port, ""
        else:
            if not c.raddr or c.status not in ACTIVE_OR_NONE:
                continue
            rip, rport = c.raddr.ip, c.raddr.port
            if not is_public(rip):          # cheap filter BEFORE any process lookup
                continue
            info = get_proc(pid, now)
            pids_now.add(pid)
            k = (pid, c.laddr.port, rip, rport)
            keys.add(k)
            if not first and k not in prev_keys:
                starts[(info["name"], rip)].append(now)
            per_proc_remotes[pid].add(rip)
            uk = (pid, rip, rport, c.status)
            dup = uniq.get(uk)
            if dup is not None:             # same program -> same IP:port again: count it, score it once
                dup["count"] += 1
                continue
            reasons = list(info["flags"])
            rhost = resolve(rip)
            if rport in BAD_PORTS:
                reasons.append((35, f"port {rport}: {BAD_PORTS[rport]}"))
            elif rport not in COMMON_PORTS:
                reasons.append((10, f"unusual remote port {rport}"))
            if rhost == "":
                reasons.append((4, "no reverse-DNS name"))
            b = beacon_reason(info["name"], rip)
            if b:
                reasons.append((35, b))
            if ABUSE_KEY:
                if rip not in abuse_cache:
                    abuse_cache[rip] = None
                    abuse_q.put(rip)
                sc = abuse_cache.get(rip)
                if sc is not None and sc >= 25:
                    reasons.append((40, f"AbuseIPDB reports this IP ({sc}% confidence)"))
        entry = {"pid": pid, "proc": info["name"], "exe": info["exe"], "rip": rip,
                 "rport": rport, "host": rhost or "", "status": c.status,
                 "reasons": reasons, "count": 1}
        conns.append(entry)
        if rip != "(listening)":
            uniq[(pid, rip, rport, c.status)] = entry
    for pid in [p for p in pid_cache if p not in pids_now]:   # forget processes with no connections
        del pid_cache[pid]
    # many distinct destinations from one process
    for c in conns:
        n_ips = len(per_proc_remotes.get(c["pid"], ()))
        if n_ips > 40:
            c["reasons"].append((15, f"talking to {n_ips} different IPs"))
    prev_keys = keys
    trim(starts, 2000)
    trim(logged, 2000)

    nodes, edges, out_conns = {}, {}, []
    for c in conns:
        score = min(100, sum(p for p, _ in c["reasons"]))
        why = [r for _, r in c["reasons"]]
        pid_id, rid = f"p{c['pid']}", f"r{c['rip']}"
        n = nodes.get(pid_id)
        if n is None:
            n = nodes[pid_id] = {"id": pid_id, "type": "proc", "label": c["proc"], "score": 0,
                                 "_r": set(), "extra": c["exe"] or "(path unavailable)"}
        if score > n["score"]:
            n["score"] = score
        n["_r"].update(why)
        if c["rip"] != "(listening)":
            m = nodes.get(rid)
            if m is None:
                m = nodes[rid] = {"id": rid, "type": "remote", "label": c["rip"], "score": 0,
                                  "_r": set(), "extra": c["host"]}
            if score > m["score"]:
                m["score"] = score
            m["_r"].update(why)
            if c["host"]:
                m["extra"] = c["host"]
            ek = (pid_id, rid)                     # one edge per program/destination pair
            if score > edges.get(ek, -1):
                edges[ek] = score
        out_conns.append({"score": score, "proc": c["proc"], "pid": c["pid"], "exe": c["exe"],
                          "remote": f"{c['rip']}:{c['rport']}", "host": c["host"],
                          "status": c["status"], "reasons": why, "count": c["count"]})
        if score >= 50:
            sig = (c["proc"], c["rip"], c["rport"], tuple(why))
            if sig not in logged:
                logged.add(sig)
                write_log({"time": time.strftime("%Y-%m-%d %H:%M:%S"), **out_conns[-1]})
    out_conns.sort(key=lambda x: -x["score"])
    flagged = sum(1 for c in out_conns if c["score"] >= 30)
    history.append({"t": now, "total": sum(c["count"] for c in conns), "flagged": flagged})
    node_list = sorted(nodes.values(), key=lambda n: -n["score"])[:NODE_CAP]
    keep = {n["id"] for n in node_list}
    for n in node_list:
        n["reasons"] = sorted(n.pop("_r"))
    edge_list = [{"s": s_, "t": t_, "score": sc} for (s_, t_), sc in edges.items() if s_ in keep and t_ in keep]
    with lock:
        STATE.update(ts=now, total=sum(c["count"] for c in conns), nodes=node_list, edges=edge_list,
                     conns=out_conns[:400], history=list(history), error="")
        publish()


def poll_loop():
    first = True
    while True:
        t0 = time.perf_counter()
        try:
            poll_once(first)
        except Exception as e:  # keep running no matter what
            with lock:
                STATE["error"] = f"poll error: {e}"
                publish()
        first = False
        took = time.perf_counter() - t0
        idle = time.time() - last_view[0] > 30            # nobody looking at the dashboard
        # never spend more than ~20% of a core: back off if a poll is slow
        time.sleep(max(POLL_SECONDS * (2 if idle else 1), took * 4))


# ----------------------------------------------------------------- web server
class Handler(BaseHTTPRequestHandler):
    timeout = 10                      # drop stalled connections (slow-loris)
    server_version = "NetWatch"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
                         "frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # block DNS-rebinding: only accept our own Host header
        if self.headers.get("Host", "") not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return self._send(403, b"forbidden", "text/plain")
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return self._send(403, b"forbidden", "text/plain")     # another website is calling us
        if self.path == "/api/state":
            last_view[0] = time.time()
            return self._send(200, STATE_JSON, "application/json")   # pre-serialized once per poll
        if self.path == "/api/about":
            return self._send(200, ABOUT_JSON, "application/json")
        if self.path in ("/", "/index.html"):
            return self._send(200, HTML.encode(), "text/html; charset=utf-8")
        self._send(404, b"not found", "text/plain")

    def _no(self):
        self._send(405, b"read-only", "text/plain")

    do_POST = do_PUT = do_DELETE = do_PATCH = _no


HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>NetWatch</title>
<style>
:root{--bg:#0f1419;--pane:#18202a;--line:#2a3542;--fg:#e6edf3;--mut:#8b98a5;--ok:#3fb950;--mid:#d29922;--hi:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px system-ui,Segoe UI,sans-serif}
header{display:flex;gap:24px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
h1{font-size:18px;margin:0}.stat b{font-size:20px;display:block}.stat span{color:var(--mut);font-size:12px}
main{display:grid;grid-template-columns:1fr 340px;gap:12px;padding:12px 20px}
.pane{background:var(--pane);border:1px solid var(--line);border-radius:8px;padding:10px}
canvas{width:100%;display:block;border-radius:6px}
#err{color:var(--hi);padding:6px 20px}
#fbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:10px 20px;border-bottom:1px solid var(--line);background:var(--pane)}
#fbar input,#fbar select{background:#0f1419;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 9px;font:inherit}
#fbar input{min-width:260px;flex:1;max-width:420px}#fbar button{background:#222c38;color:#c9d1d9;border:1px solid #2a3542;border-radius:6px;padding:6px 12px;cursor:pointer}
#fcount{color:var(--mut);font-size:12px}
#help{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:flex-start;justify-content:center;padding:4vh 16px;z-index:10;overflow:auto}
#help.open{display:flex}
#helpbox{background:var(--pane);border:1px solid var(--line);border-radius:12px;max-width:720px;width:100%;padding:20px 22px}
#helpbox h2{margin:0 0 4px;font-size:18px}#helpbox h3{margin:18px 0 6px;font-size:14px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em}
#helpbox details{border-bottom:1px solid var(--line);padding:6px 0}#helpbox summary{cursor:pointer;font-weight:600}#helpbox details p{margin:6px 0;color:var(--mut)}
#helpbox textarea{width:100%;height:170px;background:#0f1419;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px;font:12px ui-monospace,Consolas,monospace}
.hb{background:#222c38;color:#c9d1d9;border:1px solid #2a3542;border-radius:6px;padding:7px 13px;cursor:pointer;font:inherit;margin:4px 6px 4px 0}
.hb.pri{background:#1f6feb;color:#fff;border-color:#388bfd}.hb:disabled{opacity:.5;cursor:not-allowed}
#hmsg{min-height:1.2em;color:var(--ok);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:500}
.badge{display:inline-block;min-width:34px;text-align:center;border-radius:10px;padding:1px 7px;color:#000;font-weight:600}
.s0{background:var(--ok)}.s1{background:var(--mid)}.s2{background:var(--hi)}
.why{color:var(--mut);font-size:12px}label{color:var(--mut);font-size:13px;margin-left:8px}
#side h3{margin:4px 0 8px;font-size:14px}#detail{white-space:pre-wrap;word-break:break-word;font-size:13px;color:var(--mut)}
@media(max-width:1000px){main{grid-template-columns:1fr}}
</style></head><body>
<header><h1>NetWatch <small id="ver" style="color:#8b98a5;font-size:12px"></small></h1>
<div class="stat"><b id="tot">0</b><span>public connections</span></div>
<div class="stat"><b id="rev" style="color:var(--mid)">0</b><span>to review (30+)</span></div>
<div class="stat"><b id="hi" style="color:var(--hi)">0</b><span>high risk (60+)</span></div>
<label><input type="checkbox" id="onlysus"> graph: only flagged</label>
<label><input type="checkbox" id="allrows"> table: show normal too</label>
<button id="helpbtn" type="button" style="margin-left:12px;background:#1f6feb;color:#fff;border:1px solid #388bfd;border-radius:6px;padding:4px 12px;cursor:pointer">Help &amp; Support</button>
<button id="unpin" style="margin-left:12px;background:#222c38;color:#c9d1d9;border:1px solid #2a3542;border-radius:6px;padding:4px 10px;cursor:pointer">Unpin all</button>
<span style="color:#8b98a5;font-size:12px">drag nodes to arrange (stay pinned) - double-click to unpin</span></header>
<div id="fbar" role="search"><input id="fq" type="search" placeholder="Filter: program, IP, domain, port, reason..." aria-label="Filter connections" autocomplete="off" spellcheck="false">
<select id="fprog" aria-label="Program"><option value="">All programs</option></select>
<select id="flvl" aria-label="Minimum risk"><option value="0">All risk levels</option><option value="30">Review and high (30+)</option><option value="60">High risk only (60+)</option></select>
<button id="fclear" type="button">Clear filters</button><span id="fcount"></span></div>
<div id="err"></div>
<main><div>
<div class="pane"><canvas id="g" height="460"></canvas></div>
<div class="pane" style="margin-top:12px"><canvas id="h" height="110"></canvas></div>
<div class="pane" style="margin-top:12px"><table><thead><tr><th>Risk</th><th>Process</th><th>Remote</th><th>Why</th></tr></thead><tbody id="rows"></tbody></table></div>
</div><div class="pane" id="side"><h3>Details</h3><div id="detail">Click a node in the graph.<br><br><b style="color:#58a6ff">&#9632; Blue square</b> = program (normal)<br><b style="color:#b392f0">&#9679; Purple circle</b> = destination (normal)<br><b style="color:#d29922">Amber</b> = worth reviewing<br><b style="color:#f85149">Red</b> = high risk<br><br>Risk colors override the blue/purple, so anything amber or red stands out.</div></div></main>
<div id="help" role="dialog" aria-modal="true" aria-labelledby="htitle"><div id="helpbox">
<div style="display:flex;justify-content:space-between;align-items:flex-start"><div><h2 id="htitle">Help &amp; Support</h2><div id="hver" style="color:var(--mut);font-size:12px"></div></div><button class="hb" id="hclose" type="button">Close (Esc)</button></div>
<h3>Contact the creator</h3>
<p style="margin:0 0 6px;color:var(--mut)">Opens the contact form on the NetWatch website in your browser. NetWatch itself sends nothing over the internet.</p>
<button class="hb pri" id="hcontact" type="button">Open contact form</button><button class="hb" id="hupdate" type="button">Check for updates</button>
<div id="hnosite" style="color:var(--mid);font-size:12px;display:none">The support website address is not set in this build yet (see SITE_URL in netwatch.py).</div>
<h3>Diagnostics to paste into your message</h3>
<p style="margin:0 0 6px;color:var(--mut)">Read it first. By default it holds only versions and counts: no IP addresses, no program names, no file paths.</p>
<label style="font-size:13px"><input type="checkbox" id="hdetail"> Also include the top flagged connections (program and remote address)</label>
<textarea id="hdiag" readonly aria-label="Diagnostics report"></textarea>
<button class="hb pri" id="hcopy" type="button">Copy diagnostics</button><button class="hb" id="hsave" type="button">Save as file</button><div id="hmsg" role="status"></div>
<h3>Quick fixes</h3>
<details><summary>The graph is empty or many programs show "path not readable"</summary><p>Close NetWatch and start it again as Administrator (right-click, Run as administrator). Windows hides other programs' details from a normal user.</p></details>
<details><summary>"Port 8765 is already in use"</summary><p>An older NetWatch is still running. Close its console window, or end NetWatch.exe in Task Manager, then start it again.</p></details>
<details><summary>No domain names are shown</summary><p>Names come from the Windows DNS cache and appear shortly after a connection starts. Give it 10 to 20 seconds. Addresses with no name stay as plain IPs.</p></details>
<details><summary>My antivirus flags NetWatch.exe</summary><p>Programs packaged with PyInstaller that read network connections are sometimes flagged by mistake. Upload the file to virustotal.com and compare its SHA-256 with the one on the download page. If in doubt, run netwatch.py from source instead.</p></details>
<details><summary>A connection is red. Is my PC hacked?</summary><p>Not necessarily. Click the node to see the reasons, then check the program and the address. NetWatch only points at things worth a look. It does not block anything.</p></details>
<details><summary>Where are alerts saved?</summary><p>In %LOCALAPPDATA%\NetWatch\alerts.jsonl on this PC. They never leave it.</p></details>
</div></div>
<script>
const $=id=>document.getElementById(id);
const col=s=>s>=60?'#f85149':s>=30?'#d29922':'#3fb950', cls=s=>s>=60?'s2':s>=30?'s1':'s0';
let st=null,pos={},sel=null,hover=null;
const F={q:'',lvl:0,prog:'',on:false};
function connOk(c){
 if(c.score<F.lvl)return false;
 if(F.prog&&c.proc!==F.prog)return false;
 if(F.q&&!(c.proc+' '+c.pid+' '+c.remote+' '+c.host+' '+c.exe+' '+c.reasons.join(' ')).toLowerCase().includes(F.q))return false;
 return true}
function nodeOk(n){
 if(n.score<F.lvl)return false;
 if(F.prog&&!(n.type==='proc'&&n.label===F.prog))return false;
 if(F.q&&!(n.label+' '+(n.extra||'')+' '+n.reasons.join(' ')).toLowerCase().includes(F.q))return false;
 return true}
function fillPrograms(){const cnt={};st.conns.forEach(c=>{cnt[c.proc]=(cnt[c.proc]||0)+(c.count||1)});
 const names=Object.keys(cnt).sort((a,b)=>cnt[b]-cnt[a]||a.localeCompare(b)),key=names.map(n=>n+cnt[n]).join('|'),sel=$('fprog');
 if(sel._k===key)return;sel._k=key;const cur=F.prog;sel.replaceChildren();
 const o0=document.createElement('option');o0.value='';o0.textContent='All programs ('+names.length+')';sel.append(o0);
 names.forEach(n=>{const o=document.createElement('option');o.value=n;o.textContent=n+'  ('+cnt[n]+')';sel.append(o)});
 if(cur&&!cnt[cur]){const o=document.createElement('option');o.value=cur;o.textContent=cur+'  (none now)';sel.append(o)}
 sel.value=cur}
function setFilter(){F.q=$('fq').value.trim().toLowerCase();F.prog=$('fprog').value;F.lvl=+$('flvl').value;F.on=!!(F.q||F.prog||F.lvl);if(st)render();wake(180)}
let ft=0;$('fq').addEventListener('input',()=>{clearTimeout(ft);ft=setTimeout(setFilter,150)});
$('fprog').onchange=setFilter;$('flvl').onchange=setFilter;
$('fclear').onclick=()=>{$('fq').value='';$('fprog').value='';$('flvl').value='0';setFilter()};
let ABOUT=null;
fetch('/api/about').then(r=>r.json()).then(a=>{ABOUT=a;$('ver').textContent='v'+a.version;$('hver').textContent='NetWatch v'+a.version;
 if(!a.site){$('hcontact').disabled=true;$('hupdate').disabled=true;$('hnosite').style.display='block'}}).catch(()=>{});
function diagText(){
 const a=ABOUT||{},c=st?st.conns:[],d=new Date();
 let t=['NetWatch diagnostics','Version: '+(a.version||'?'),'System: '+(a.os||'?'),'Runs as: '+(a.frozen?'packaged .exe':'Python '+(a.python||'?')),
  'Administrator: '+(a.admin?'yes':'no'),'Dashboard error: '+((st&&st.error)||'none'),
  'Connections: '+(st?st.total:'?')+' (to review: '+c.filter(x=>x.score>=30).length+', high risk: '+c.filter(x=>x.score>=60).length+')',
  'Time: '+d.toString()];
 if($('hdetail').checked){t.push('','Top flagged connections:');const f=c.filter(x=>x.score>=30).slice(0,10);
  if(!f.length)t.push('(none)');f.forEach(x=>t.push(x.score+'  '+x.proc+' -> '+x.remote+'  '+x.reasons.join('; ')))}
 t.push('','Describe the problem here:','');return t.join('\n')}
function refreshDiag(){$('hdiag').value=diagText()}
let lastFocus=null;
function openHelp(){lastFocus=document.activeElement;$('help').classList.add('open');$('hmsg').textContent='';refreshDiag();$('hclose').focus()}
function closeHelp(){$('help').classList.remove('open');if(lastFocus)lastFocus.focus()}
$('helpbtn').onclick=openHelp;$('hclose').onclick=closeHelp;
$('help').addEventListener('click',e=>{if(e.target===$('help'))closeHelp()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('help').classList.contains('open'))closeHelp()});
$('hdetail').onchange=refreshDiag;
const go=h=>{if(ABOUT&&ABOUT.site)window.open(ABOUT.site+h,'_blank','noopener,noreferrer')};
$('hcontact').onclick=()=>go('#contact');$('hupdate').onclick=()=>go('#get');
$('hcopy').onclick=async()=>{refreshDiag();const t=$('hdiag').value;
 try{await navigator.clipboard.writeText(t);$('hmsg').textContent='Copied. Paste it into the contact form.'}
 catch(e){$('hdiag').select();$('hmsg').textContent=document.execCommand('copy')?'Copied. Paste it into the contact form.':'Select the text above and copy it with Ctrl+C.'}};
$('hsave').onclick=()=>{refreshDiag();const u=URL.createObjectURL(new Blob([$('hdiag').value],{type:'text/plain'})),a=document.createElement('a');
 a.href=u;a.download='netwatch-diagnostics.txt';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),2000);$('hmsg').textContent='Saved as netwatch-diagnostics.txt. Attach it or paste it into your message.'};
let sig='';
async function load(){if(document.hidden)return;try{const r=await fetch('/api/state');st=await r.json();render();
 const live=new Set(st.nodes.map(n=>n.id));for(const k in pos)if(!live.has(k))delete pos[k];   // no leak for vanished nodes
 const g=st.nodes.map(n=>n.id).join()+'|'+st.edges.length;wake(g!==sig?180:3);sig=g}catch(e){$('err').textContent='Lost connection to NetWatch backend'}}
setInterval(load,2000);load();
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load()});
let awake=180;function wake(n){awake=Math.max(awake,n||120)}   // frames of physics/drawing still needed
function render(){
 $('err').textContent=st.error||'';
 $('tot').textContent=st.total;
 $('rev').textContent=st.conns.filter(c=>c.score>=30).length;
 $('hi').textContent=st.conns.filter(c=>c.score>=60).length;
 const tb=$('rows');tb.replaceChildren();
 const showAll=$('allrows').checked;
 fillPrograms();
 const rowsAll=st.conns.filter(connOk).filter(c=>showAll||F.on||c.score>=30),shown=rowsAll.slice(0,150);
 $('fcount').textContent=F.on?('Showing '+shown.length+(rowsAll.length>shown.length?' of '+rowsAll.length:'')+' matching of '+st.conns.length+' connections'):'';
 shown.forEach(c=>{
  const tr=document.createElement('tr');
  const a=document.createElement('td'),b=document.createElement('span');b.className='badge '+cls(c.score);b.textContent=c.score;a.append(b);
  const p=document.createElement('td');p.textContent=c.proc;p.title=c.exe;
  const r=document.createElement('td');r.textContent=c.remote+(c.host?' ('+c.host+')':'')+(c.count>1?'  \u00d7'+c.count:'');
  const w=document.createElement('td');w.className='why';w.textContent=c.reasons.join('; ');
  tr.append(a,p,r,w);tb.append(tr)});
 drawHist();
}
$('allrows').onchange=()=>st&&render();
$('onlysus').addEventListener('change',()=>wake(180));
// ---------- history chart
function drawHist(){const cv=$('h'),W=cv.width=cv.clientWidth,H=cv.height,x=cv.getContext('2d');
 x.clearRect(0,0,W,H);const h=st.history;if(h.length<2)return;
 const mx=Math.max(5,...h.map(p=>p.total));
 const line=(k,c)=>{x.beginPath();h.forEach((p,i)=>{const px=i/(h.length-1)*(W-10)+5,py=H-12-(p[k]/mx)*(H-24);i?x.lineTo(px,py):x.moveTo(px,py)});x.strokeStyle=c;x.lineWidth=2;x.stroke()};
 line('total','#58a6ff');line('flagged','#d29922');
 x.fillStyle='#8b98a5';x.font='11px sans-serif';x.fillText('connections over time (blue = all, amber = flagged)',8,12)}
// ---------- force graph
const cv=$('g'),ctx=cv.getContext('2d');
function nodesEdges(){
 let ns=st.nodes.slice(),es=st.edges;
 if(F.on){const hit=new Set(ns.filter(nodeOk).map(n=>n.id));es.forEach(e=>{if(hit.has(e.s)||hit.has(e.t)){hit.add(e.s);hit.add(e.t)}});ns=ns.filter(n=>hit.has(n.id));es=es.filter(e=>hit.has(e.s)&&hit.has(e.t))}
 if($('onlysus').checked){const keep=new Set(ns.filter(n=>n.score>=30).map(n=>n.id));
  es.forEach(e=>{if(e.score>=30){keep.add(e.s);keep.add(e.t)}});ns=ns.filter(n=>keep.has(n.id));es=es.filter(e=>keep.has(e.s)&&keep.has(e.t))}
 ns.sort((a,b)=>b.score-a.score);ns=ns.slice(0,200);const ids=new Set(ns.map(n=>n.id));
 return[ns,es.filter(e=>ids.has(e.s)&&ids.has(e.t))]}
function step(){
 if(!st){setTimeout(()=>requestAnimationFrame(step),250);return}
 if(cv.clientWidth!==cv._w){cv._w=cv.clientWidth;wake(30)}
 if(!awake&&!drag){setTimeout(()=>requestAnimationFrame(step),250);return}   // settled: no physics, no redraw
 if(!drag)awake--;
 const W=cv.clientWidth;if(cv.width!==W)cv.width=W;const H=cv.height,[ns,es]=nodesEdges(),cx=W/2,cy=H/2;
 ns.forEach(n=>{if(!pos[n.id])pos[n.id]={x:cx+(Math.random()-.5)*300,y:cy+(Math.random()-.5)*300,vx:0,vy:0}});
 for(let i=0;i<ns.length;i++){const a=pos[ns[i].id];
  for(let j=i+1;j<ns.length;j++){const b=pos[ns[j].id];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy+.01,f=4500/d2,d=Math.sqrt(d2);
   a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f}
  a.vx+=(cx-a.x)*.004;a.vy+=(cy-a.y)*.004}
 es.forEach(e=>{const a=pos[e.s],b=pos[e.t],dx=b.x-a.x,dy=b.y-a.y,d=Math.hypot(dx,dy)+.01,f=(d-90)*.02;
  a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f});
 ns.forEach(n=>{const p=pos[n.id];if(p.fixed){p.vx=p.vy=0;return}p.vx*=.8;p.vy*=.8;p.x=Math.max(20,Math.min(W-20,p.x+p.vx));p.y=Math.max(20,Math.min(H-20,p.y+p.vy))});
 ctx.clearRect(0,0,W,H);
 if(!ns.length){ctx.fillStyle='#8b98a5';ctx.font='14px sans-serif';ctx.textAlign='center';
  ctx.fillText(F.on?'No connections match the filter. Click "Clear filters".':$('onlysus').checked?'Nothing flagged right now - every connection looks normal. Untick "only flagged" to see all.':'No public connections yet...',W/2,H/2);ctx.textAlign='left'}
 es.forEach(e=>{const a=pos[e.s],b=pos[e.t];ctx.strokeStyle=e.score>=30?col(e.score):'#2f3b4a';ctx.lineWidth=e.score>=30?2:1;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke()});
 ns.forEach(n=>{const p=pos[n.id],c=n.score>=30?col(n.score):(n.type==='proc'?'#58a6ff':'#b392f0'),r=n.type==='proc'?9:6;ctx.fillStyle=c;
  if(n.type==='proc')ctx.fillRect(p.x-r,p.y-r,2*r,2*r);else{ctx.beginPath();ctx.arc(p.x,p.y,r,0,7);ctx.fill()}
  if(p.fixed){ctx.fillStyle='#fff';ctx.beginPath();ctx.arc(p.x,p.y,2.5,0,7);ctx.fill()}   // white dot = pinned
  if(n===sel||n===hover){ctx.strokeStyle='#fff';ctx.lineWidth=2;ctx.strokeRect(p.x-r-3,p.y-r-3,2*r+6,2*r+6)}
  let t=n.label;
  if(n.type==='remote'){const h=n.extra||'';t=h?(h.length>34?h.slice(0,33)+'…':h)+'  ['+n.label+']':n.label}
  ctx.font=(n.type==='proc'?'bold ':'')+'11px sans-serif';
  const w=ctx.measureText(t).width;ctx.fillStyle='rgba(15,20,25,.75)';ctx.fillRect(p.x+r+1,p.y-8,w+6,16);
  ctx.fillStyle=n.type==='proc'?'#e6edf3':(n.score>=30?col(n.score):'#9fb0c0');ctx.fillText(t,p.x+r+4,p.y+4)});
 cv._ns=ns;requestAnimationFrame(step)}
function pick(ev){const r=cv.getBoundingClientRect(),mx=ev.clientX-r.left,my=ev.clientY-r.top;let best=null,bd=14;
 (cv._ns||[]).forEach(n=>{const p=pos[n.id];if(!p)return;const d=Math.hypot(p.x-mx,p.y-my);if(d<bd){bd=d;best=n}});return best}
let drag=null;
cv.style.touchAction='none';
cv.addEventListener('pointerdown',e=>{const n=pick(e);if(!n)return;wake(120);const p=pos[n.id];
 drag={n,moved:false,was:!!p.fixed,dx:0,dy:0};const r=cv.getBoundingClientRect();drag.dx=p.x-(e.clientX-r.left);drag.dy=p.y-(e.clientY-r.top);
 p.fixed=true;cv.setPointerCapture(e.pointerId);cv.style.cursor='grabbing'});
cv.addEventListener('pointermove',e=>{
 if(drag){const r=cv.getBoundingClientRect(),p=pos[drag.n.id];drag.moved=true;
  p.x=Math.max(15,Math.min(cv.width-15,e.clientX-r.left+drag.dx));p.y=Math.max(15,Math.min(cv.height-15,e.clientY-r.top+drag.dy));p.vx=p.vy=0;return}
 const h2=pick(e);if(h2!==hover){hover=h2;wake(2)}cv.style.cursor=hover?'grab':'default'});
cv.addEventListener('pointerup',e=>{if(!drag)return;const n=drag.n;
 if(!drag.moved){pos[n.id].fixed=drag.was;showDetail(n)}   // plain click = select, pin state unchanged
 drag=null;cv.style.cursor='grab'});
cv.addEventListener('dblclick',e=>{const n=pick(e);if(n){pos[n.id].fixed=false;wake(150)}});   // double-click = unpin
$('unpin').onclick=()=>{Object.values(pos).forEach(p=>p.fixed=false);wake(150)};
function showDetail(n){sel=n;wake(3);const d=$('detail');if(!sel){d.textContent='Click a node in the graph.';return}
 d.textContent=(sel.type==='proc'?'Program: ':'Remote IP: ')+sel.label+'\n'+(sel.extra?(sel.type==='proc'?'Path: ':'Host: ')+sel.extra+'\n':'')+'Risk score: '+sel.score+'\n\n'+(sel.reasons.length?'Why flagged:\n- '+sel.reasons.join('\n- '):'No suspicious indicators.')};
requestAnimationFrame(step);
</script></body></html>"""


def main():
    threading.Thread(target=rdns_worker, daemon=True).start()
    threading.Thread(target=dns_cache_worker, daemon=True).start()
    if ABUSE_KEY:
        threading.Thread(target=abuse_worker, daemon=True).start()
    threading.Thread(target=poll_loop, daemon=True).start()
    try:
        ThreadingHTTPServer.daemon_threads = True
        srv = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError:
        sys.exit(f"Port {PORT} is already in use - an older NetWatch is probably still running.\n"
                 "Close its console window (or end NetWatch.exe / python.exe in Task Manager) and start again.")
    url = f"http://{HOST}:{PORT}"
    print(f"NetWatch {VERSION} running at {url}  (Ctrl+C to stop)\nHigh-risk events are logged to {LOG_FILE}")
    try:
        webbrowser.open(url)
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
