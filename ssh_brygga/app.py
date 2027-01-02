#!/usr/bin/env python3
"""SSH Bridge: MCP server with permissions per client and device. Standard library only."""
import hashlib, html, json, os, re, secrets, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DATA = os.environ.get("DATA_DIR", "/data")
INGRESS_IP = os.environ.get("INGRESS_IP", "172.30.32.2")
MCP_PORT = int(os.environ.get("MCP_PORT", "8722"))
UI_PORT = int(os.environ.get("UI_PORT", "8099"))
LEVELS = ["none", "read", "control", "full (ask first)", "full (no asking)"]
APPROVAL_TTL = 600  # seconds
OUTPUT_LIMIT = 20_000  # bytes of command output that are kept
LOG_LIMIT = 5_000_000  # bytes before a log is rotated
LOG_KEEP = 5  # old files kept of the command log
DENIED_LIMIT = 1_000_000  # bytes, separate log for denied calls (one old file is kept)
DENIED_PER_MINUTE = 20  # logged denials per client
CSRF = secrets.token_urlsafe(32)  # new at every start
DENIALS = {}
TABS = (("devices", "Devices"), ("access", "Access"), ("log", "Log"), ("setup", "Setup"))
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._\\-]{0,63}")
LOCK = threading.RLock()
# (read commands, control commands) suggested for new devices
PRESETS = {
    "linux": ("status = uptime; df -h; free -h", ""),
    "windows": ("status = systeminfo\ndisks = powershell -NoProfile -Command Get-PSDrive", ""),
    "unifi": ("status = uptime; df -h", ""),
    "webos": ("status = uptime; df -h", ""),
    "other": ("status = uptime", ""),
}


def path(*p):
    return os.path.join(DATA, *p)


def key_file(name, dev):
    """The private key used for a device: its own, or the shared bridge key."""
    return path("keys", name) if dev.get("own_key") else path("id_ed25519")


def public_key(name, dev):
    with open(key_file(name, dev) + ".pub") as f:
        return f.read().strip()


def make_key(file, comment):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", file], check=True)


def set_own_key(name, wanted):
    """Creates the device's key, or removes it so that a later one is new."""
    file = path("keys", name)
    if wanted and not os.path.exists(file):
        os.makedirs(path("keys"), exist_ok=True)
        make_key(file, "ssh-bridge-" + name)
    if not wanted:
        for old in (file, file + ".pub"):
            if os.path.exists(old):
                os.remove(old)


def load():
    try:
        with open(path("config.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"enabled": True, "devices": {}, "clients": {}}


def save(cfg):
    with open(path("config.tmp"), "w") as f:
        json.dump(cfg, f, indent=1)
    os.replace(path("config.tmp"), path("config.json"))


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def printable_utf8(value):
    """Text that can always be stored and shown, whatever the client sent."""
    return value.encode("utf-8", "backslashreplace").decode() if isinstance(value, str) else value


def audit(**entry):
    name, limit, keep = "audit.jsonl", LOG_LIMIT, LOG_KEEP
    with LOCK:
        if entry.get("result") == "denied":
            name, limit, keep = "denied.jsonl", DENIED_LIMIT, 1
            now = time.time()
            recent = [t for t in DENIALS.get(entry.get("client"), []) if now - t < 60]
            DENIALS[entry.get("client")] = recent + [now] if len(recent) < DENIED_PER_MINUTE else recent
            if len(recent) >= DENIED_PER_MINUTE:
                return
            entry = {k: v[:500] if isinstance(v, str) else v for k, v in entry.items()}
        log = path(name)
        if os.path.exists(log) and os.path.getsize(log) > limit:
            for i in range(keep - 1, 0, -1):
                if os.path.exists(f"{log}.{i}"):
                    os.replace(f"{log}.{i}", f"{log}.{i + 1}")
            os.replace(log, log + ".1")
        entry = {k: printable_utf8(v) for k, v in entry.items()}
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": time.strftime("%F %T"), **entry}, ensure_ascii=False) + "\n")


def runnable(command):
    """False for text that cannot be logged exactly or passed to ssh as it is."""
    try:
        command.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return "\0" not in command


def pending():
    """Approval requests that have not expired."""
    try:
        with open(path("approvals.json")) as f:
            items = json.load(f)
    except FileNotFoundError:
        return {}
    return {i: r for i, r in items.items() if time.time() - r["time"] < APPROVAL_TTL}


def save_pending(items):
    with open(path("approvals.tmp"), "w") as f:
        json.dump(items, f)
    os.replace(path("approvals.tmp"), path("approvals.json"))


def drop_pending(**match):
    save_pending({i: r for i, r in pending().items() if any(r[k] != v for k, v in match.items())})


def approval(client, device, command):
    """None if the command is approved (valid once), otherwise the answer to the AI."""
    if len(command) > 2000 or any(not c.isprintable() and c not in "\n\t" for c in command):
        return "Denied: command too long or contains hidden characters."
    with LOCK:
        items = pending()
        wanted = (client, device, command)
        i = next((i for i, r in items.items() if (r["client"], r["device"], r["command"]) == wanted), None)
        if i and items[i]["approved"]:
            del items[i]
            save_pending(items)
            return None
        if not i:
            if sum(r["client"] == client for r in items.values()) >= 5:
                return "Denied: too many requests are already waiting."
            items[secrets.token_hex(8)] = {"client": client, "device": device, "command": command,
                                           "time": time.time(), "approved": False}
            save_pending(items)
            audit(client=client, device=device, command=command, result="waiting for approval")
    return ("Waiting for approval. Ask the user to approve it in the SSH Bridge interface, then call "
            "run_shell again with exactly the same command within 10 minutes.")


def overrides(client_cfg):
    """Active setup-mode entries: {device or "*": expiry, where 0 means until stopped}."""
    return {d: t for d, t in client_cfg.get("override", {}).items() if not t or t > time.time()}


def effective(cfg, client, device):
    """(level, setup_mode). Setup mode overrides the saved level without changing it."""
    client_cfg = cfg["clients"].get(client, {})
    active = overrides(client_cfg)
    level = client_cfg.get("perms", {}).get(device, 0)
    if cfg["devices"].get(device, {}).get("protected"):
        return min(level, 3), False  # never without approval
    if device in cfg["devices"] and (device in active or "*" in active):
        return 4, True
    return level, False


def commands(text):
    """Lines of the form 'name = command'."""
    out = {}
    for line in text.splitlines():
        name, sep, cmd = line.partition("=")
        if sep and NAME.fullmatch(name.strip()) and cmd.strip():
            out[name.strip()] = cmd.strip()
    return out


def allowed(dev, level):
    out = {}
    if level >= 1:
        out.update(commands(dev["read"]))
    if level >= 2:
        out.update(commands(dev["control"]))
    return out


def install_key(name, dev, password):
    """Adds the bridge public key using a one-time password. The password is never stored or logged."""
    key = public_key(name, dev)
    remote = (f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && {{ grep -qF '{key}' ~/.ssh/authorized_keys 2>/dev/null"
              f" || printf '\\n%s\\n' '{key}' >> ~/.ssh/authorized_keys; }} && chmod 600 ~/.ssh/authorized_keys")
    args = ["ssh", "-F", "/dev/null", "-p", str(dev["port"]), "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + path("hosts", name),
            "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1"]
    if dev.get("legacy"):
        args += ["-o", "HostKeyAlgorithms=+ssh-rsa"]
    args += ["-l", dev["user"], "--", dev["host"], remote]
    env = {**os.environ, "SSH_ASKPASS": os.environ.get("ASKPASS", "/askpass"),
           "SSH_ASKPASS_REQUIRE": "force", "BRYGGA_PW": password}
    try:
        r = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors="replace", timeout=40)
    except subprocess.TimeoutExpired:
        return "No response from the device."
    if r.returncode:
        return "The key was not installed: " + r.stderr.strip()[-300:]
    code, output = run_ssh(name, dev, "echo ok")
    audit(client="ui", device=name, tool="install_key", result=code)
    if code:
        return "Key installed, but logging in with it failed: " + output.strip()[-300:]
    return "Done. The bridge now logs in with its key."


def run_ssh(name, dev, command, timeout=60):
    args = ["ssh", "-F", "/dev/null", "-i", key_file(name, dev), "-p", str(dev["port"]),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + path("hosts", name)]
    if dev.get("legacy"):
        args += ["-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa"]
    args += ["-l", dev["user"], "--", dev["host"], command]
    kept, total = bytearray(), [0]
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def drain():  # keep the start, throw the rest away
        while chunk := proc.stdout.read1(65536):
            total[0] += len(chunk)
            kept.extend(chunk[:OUTPUT_LIMIT - len(kept)])

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        code = proc.wait(timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        code = "timeout"
    reader.join(5)
    text = bytes(kept).decode(errors="replace")
    if total[0] > OUTPUT_LIMIT:
        text += "\n[output truncated]"
    return code, text


TOOLS = [
    {"name": "list_devices", "description": "Devices you can access, your level and the named commands.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "run_named", "description": "Run a named command on a device.",
     "inputSchema": {"type": "object", "properties": {"device": {"type": "string"}, "name": {"type": "string"}},
                     "required": ["device", "name"]}},
    {"name": "run_shell", "description": "Run any command. Requires a full level. May need user approval first; if so, call again with the same command.",
     "inputSchema": {"type": "object", "properties": {"device": {"type": "string"}, "command": {"type": "string"}},
                     "required": ["device", "command"]}},
]


def call_tool(client, tool, args):
    """Returns (text, is_error). Reloads the configuration so that changes apply at once."""
    cfg = load()
    perms = {d: effective(cfg, client, d)[0] for d in cfg["devices"]}
    if tool == "list_devices":
        return json.dumps({n: {"level": LEVELS[perms[n]], "commands": list(allowed(d, perms[n]))}
                           for n, d in cfg["devices"].items() if perms.get(n)}, ensure_ascii=False), False
    device = str(args.get("device", ""))
    dev, (level, setup) = cfg["devices"].get(device), effective(cfg, client, device)
    command = None
    if dev and level and tool == "run_named":
        command = allowed(dev, level).get(str(args.get("name", "")))
    elif dev and level >= 3 and tool == "run_shell":
        command = str(args.get("command", "")) or None
    if command is None:
        audit(client=client, device=device, tool=tool, result="denied",
              requested=str(args.get("name") or args.get("command") or ""))
        return "Denied: no permission, or the device/command does not exist.", True
    if not runnable(command):
        audit(client=client, device=device, tool=tool, result="denied", requested=command)
        return "Denied: the command contains characters that cannot be logged.", True
    if tool == "run_shell" and level < 4:
        answer = approval(client, device, command)
        if answer:
            return answer, True
    entry = {"client": client, "device": device, "tool": tool, "command": command, "id": secrets.token_hex(8),
             **({"setup_mode": True} if setup else {})}
    audit(**entry, result="running")  # if this cannot be written, nothing runs
    code, output = run_ssh(device, dev, command, 600 if setup else 60)
    audit(**entry, result=code)
    return f"exit: {code}\n{output}", code != 0


class Server(ThreadingHTTPServer):
    daemon_threads = True
    max_total, max_per_ip = 64, 16

    def __init__(self, *args):
        self.open, self.guard_lock = {}, threading.Lock()
        super().__init__(*args)

    def process_request(self, request, address):
        ip = address[0]
        with self.guard_lock:
            if sum(self.open.values()) >= self.max_total or self.open.get(ip, 0) >= self.max_per_ip:
                return self.shutdown_request(request)
            self.open[ip] = self.open.get(ip, 0) + 1
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.guard_lock:
                self.open[address[0]] -= 1


class Base(BaseHTTPRequestHandler):
    timeout = 20  # seconds of silence on a connection

    def log_message(self, *a):  # the path may contain a token
        pass

    def reply(self, status, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= 100_000:
            raise ValueError("request too large")
        return self.rfile.read(n).decode()


class Mcp(Base):
    def client(self):
        m = re.fullmatch(r"/c/([\w-]+)/mcp", self.path)
        if m:
            token = m[1]
        elif self.path == "/mcp":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        else:
            return None
        h = digest(token)
        return next((n for n, c in load()["clients"].items() if c["hash"] == h), None)

    def do_GET(self):
        self.reply(405)

    def do_POST(self):
        if self.headers.get("Origin"):  # no direct calls from browsers
            return self.reply(403)
        client = self.client()
        if not client:
            return self.reply(401)
        if not load()["enabled"]:
            return self.reply(503, b"The bridge is turned off")
        try:
            msg = json.loads(self.body())
            method, mid, params = msg["method"], msg.get("id"), msg.get("params") or {}
            if not isinstance(params, dict) or not isinstance(params.get("arguments") or {}, dict):
                raise ValueError("bad parameters")
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply(400)
        if mid is None:
            return self.reply(202)
        res = {"jsonrpc": "2.0", "id": mid}
        if method == "initialize":
            res["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                             "capabilities": {"tools": {}},
                             "serverInfo": {"name": "ssh-bridge", "version": "0.9.0"}}
        elif method == "ping":
            res["result"] = {}
        elif method == "tools/list":
            res["result"] = {"tools": TOOLS}
        elif method == "tools/call":
            text, err = call_tool(client, params.get("name"), params.get("arguments") or {})
            res["result"] = {"content": [{"type": "text", "text": text}], "isError": err}
        else:
            res["error"] = {"code": -32601, "message": "Unknown method"}
        self.reply(200, json.dumps(res).encode(), "application/json")


def esc(s):
    return html.escape(str(s), quote=True)


def form(action, inner, **hidden):
    h = "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in {**hidden, "csrf": CSRF}.items())
    return f'<form method=post action="{action}">{h}{inner}</form>'


CSS = """
:root{--bg:#f4f5f7;--card:#fff;--text:#1c1c1e;--muted:#5f6368;--line:#d9dce1;--accent:#0277bd;--danger:#c62828;--ok:#2e7d32}
@media(prefers-color-scheme:dark){:root{--bg:#111315;--card:#1d1f23;--text:#eceef1;--muted:#a6abb3;--line:#383c43;--accent:#29a3e8;--danger:#ff6b6b;--ok:#6fcf73}}
:root{color-scheme:light dark}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0 auto;max-width:640px;padding:12px;background:var(--bg);color:var(--text);font:16px/1.4 system-ui,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;gap:12px}
header form,header button{width:auto}
nav{display:grid;grid-template-columns:repeat(4,1fr);gap:4px;margin:12px 0;border-bottom:1px solid var(--line)}
nav a{padding:10px 0;text-align:center;color:var(--muted);text-decoration:none;font-weight:600;border-bottom:3px solid transparent}
nav a.on{color:var(--accent);border-color:var(--accent)}
h2{font-size:1.05rem;margin:0}
.card,details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin:10px 0}
details details{background:none;border:0;border-top:1px solid var(--line);border-radius:0;margin:8px 0 0;padding:10px 0 0}
summary{cursor:pointer;font-weight:600}
input,select,textarea,button{font:inherit;color:var(--text);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;width:100%;margin:4px 0}
input[type=checkbox]{width:auto;margin-right:8px}
button{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;cursor:pointer}
button.quiet{background:transparent;color:var(--danger);border-color:var(--line)}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px}
.row select{width:65%}
.muted{color:var(--muted);font-size:.9rem;font-weight:400}
.ok{color:var(--ok)}.bad{color:var(--danger)}
.note{border-color:var(--accent);overflow-wrap:anywhere}
.warn{border:2px solid var(--danger)}
pre,textarea{font-family:monospace;font-size:.85rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0}
"""


def button(action, tab, label, quiet=False, **hidden):
    return form(f"{action}?tab={tab}", f"<button{' class=quiet' if quiet else ''}>{label}</button>", **hidden)


def escaped_note(command):
    """Extra line that reveals lookalike and invisible characters."""
    if command.isascii():
        return ""
    shown = "".join(c if ord(c) < 128 else f"\\u{{{ord(c):04x}}}" for c in command)
    return f"<p class=bad>Contains non-ASCII characters. Check them:</p><pre>{esc(shown)}</pre>"


def devices_tab(cfg):
    out = []
    if not cfg["devices"]:
        out.append("<p class=muted>No devices yet. Add your first one below.</p>")
    for d, dev in cfg["devices"].items():
        trusted = os.path.exists(path("hosts", d))
        state = "<span class=ok>Host key trusted</span>" if trusted else "<span class=bad>Host key needed</span>"
        if dev.get("protected"):
            state += " · 🔒 Protected"
        state += " · Own key" if dev.get("own_key") else " · Shared key"
        body = f"<p class=muted>{esc(dev['user'])}@{esc(dev['host'])}:{dev['port']} · {state}</p>"
        if not trusted:
            body += button("scan", "devices", "Get host key", device=d)
        else:
            body += "<details><summary>Install SSH key</summary>" + form(
                "installkey?tab=devices", "<p class=muted>The password is used once and not stored. Linux only, not Windows.</p>"
                "<input type=password name=password placeholder='SSH password of the device' required autocomplete=off>"
                "<button>Install key</button>", device=d) + "</details>"
        body += ("<details><summary>Public key for this device</summary>"
                 f"<textarea readonly rows=4 onclick='this.select()'>{esc(public_key(d, dev))}</textarea></details>")
        body += "<details><summary>Commands</summary>" + form(
            "cmds?tab=devices", "<p class=muted>One per line: name = command</p>"
            f"<label>Read<textarea name=read rows=4>{esc(dev['read'])}</textarea></label>"
            f"<label>Control<textarea name=control rows=4>{esc(dev['control'])}</textarea></label>"
            "<button>Save commands</button>", device=d) + "</details>"
        body += "<details><summary>Edit or remove</summary>" + form(
            "editdevice?tab=devices",
            f"<label>IP or hostname<input name=host value='{esc(dev['host'])}' required></label>"
            f"<label>SSH user<input name=user value='{esc(dev['user'])}' required></label>"
            f"<label>Port<input name=port type=number value={int(dev['port'])}></label>"
            f"<label><input type=checkbox name=legacy{' checked' if dev.get('legacy') else ''}>Legacy SSH (ssh-rsa)</label>"
            f"<label><input type=checkbox name=protected{' checked' if dev.get('protected') else ''}>Protected</label>"
            "<p class=muted>Protected: no free commands without approval, no setup mode. Use it for the Home Assistant host.</p>"
            f"<label><input type=checkbox name=own_key{' checked' if dev.get('own_key') else ''}>Own SSH key</label>"
            "<p class=muted>After changing this, install the key on the device again and remove the old one there. "
            "Unticking deletes the device's own key.</p>"
            "<p class=muted>A new address or port requires a new host key.</p><button>Save device</button>",
            device=d) + button("deldevice", "devices", "Remove device", True, device=d) + "</details>"
        out.append(f"<details{'' if trusted else ' open'}><summary>{esc(d)}</summary>{body}</details>")
    opts = "".join(f"<option>{p}</option>" for p in PRESETS)
    out.append("<details><summary>＋ Add device</summary>" + form(
        "adddevice?tab=devices", "<input name=name placeholder='Name, e.g. nas' required autocapitalize=none>"
        "<input name=host placeholder='IP or hostname' required autocapitalize=none>"
        "<input name=user placeholder='SSH user' required autocapitalize=none>"
        f"<label>Port<input name=port type=number value=22></label><label>Type<select name=preset>{opts}</select></label>"
        "<label><input type=checkbox name=legacy>Legacy SSH (ssh-rsa)</label>"
        "<label><input type=checkbox name=protected>Protected (e.g. the Home Assistant host)</label>"
        "<label><input type=checkbox name=own_key>Own SSH key</label><button>Add device</button>") + "</details>")
    return "".join(out)


def access_tab(cfg):
    out = ["<p class=muted><b>read</b>: read commands. <b>control</b>: also control commands. "
           "<b>full</b>: any command, with or without your approval.</p>"]
    if not cfg["clients"]:
        out.append("<p class=muted>No AI clients yet.</p>")
    for c, cl in cfg["clients"].items():
        rows = ""
        for d in cfg["devices"]:
            cur = cl["perms"].get(d, 0)
            choices = "".join(f"<option value={i}{' selected' if i == cur else ''}>{l}</option>"
                              for i, l in enumerate(LEVELS)
                              if i < 4 or not cfg["devices"][d].get("protected"))
            rows += f'<label class=row><span>{esc(d)}</span><select name="p_{esc(d)}">{choices}</select></label>'
        targets = "<option value='*'>All unprotected devices, also new ones</option>" + "".join(
            f"<option>{esc(d)}</option>" for d, v in cfg["devices"].items() if not v.get("protected"))
        setup = "<details><summary>Setup mode (full access)</summary>" + form(
            "override?tab=access",
            "<p class=muted>Any command without approval, up to 10 minutes per command. Saved permissions return afterwards.</p>"
            f"<label>Device<select name=device>{targets}</select></label>"
            "<label>Duration<select name=hours><option value=1>1 hour</option><option value=8>8 hours</option>"
            "<option value=24>24 hours</option><option value=0>Until I stop it</option></select></label>"
            "<button>Start setup mode</button>", client=c) + "</details>"
        out.append(f"<div class=card><h2>{esc(c)}</h2>"
                   + (form("perms?tab=access", rows + "<button>Save permissions</button>", client=c) if rows
                      else "<p class=muted>Add a device first.</p>")
                   + setup + "<details><summary>Token and removal</summary>"
                   + button("newtoken", "access", "New token (the old one stops working)", True, client=c)
                   + button("delclient", "access", "Remove client", True, client=c) + "</details></div>")
    out.append("<details><summary>＋ Add AI client</summary>" + form(
        "addclient?tab=access", "<input name=name placeholder='e.g. claude or local' required autocapitalize=none>"
        "<button>Add client</button>") + "</details>")
    return "".join(out)


def log_tab(cfg):
    lines = []
    for name, count in (("audit.jsonl", 100), ("denied.jsonl", 20)):
        if os.path.exists(path(name)):
            with open(path(name), encoding="utf-8", errors="replace") as f:
                lines += f.readlines()[-count:]
    old = {"tid": "time", "klient": "client", "enhet": "device", "kommando": "command",
           "resultat": "result", "verktyg": "tool", "begärt": "requested"}
    entries = []
    for line in lines:
        try:
            entries.append({old.get(k, k): v for k, v in json.loads(line).items()})
        except ValueError:
            continue
    entries.sort(key=lambda e: str(e.get("time", "")))
    finished = {e.get("id") for e in entries if e.get("result") != "running"}
    entries = [e for e in entries if e.get("result") != "running" or e.get("id") not in finished]
    out = []
    for e in reversed(entries[-60:]):
        result = e.get("result", "")
        kind = "ok" if result == 0 else "muted" if any(w in str(result) for w in ("approv", "godk", "start", "stop", "running")) else "bad"
        label = "ok" if result == 0 else f"exit {result}" if isinstance(result, int) else result
        out.append(f"<div class=card><div class=row><b>{esc(e.get('client', ''))} → {esc(e.get('device', ''))}</b>"
                   f"<span class={kind}>{esc(label)}</span></div><span class=muted>{esc(e.get('time', ''))}</span>"
                   f"<pre>{esc(e.get('command') or e.get('requested') or e.get('tool', ''))}</pre></div>")
    return "".join(out) or "<p class=muted>Nothing yet.</p>"


def setup_tab(cfg):
    with open(path("id_ed25519.pub")) as f:
        pub = f.read().strip()
    return ("<div class=card><h2>Shared SSH key</h2><p class=muted>For devices without their own key (see each device). Tap the box to select all.</p>"
            f"<textarea readonly rows=4 onclick='this.select()'>{esc(pub)}</textarea></div>"
            f"<div class=card><h2>Connect an AI client</h2><p class=muted>Add a client under Access, then use:</p>"
            f"<pre>http://&lt;home-assistant-ip&gt;:{MCP_PORT}/c/&lt;token&gt;/mcp</pre>"
            "<p class=muted>Or /mcp with the header Authorization: Bearer &lt;token&gt;. LAN only, do not expose it to the internet.</p></div>")


def page(message="", extra="", tab="devices"):
    cfg = load()
    views = {"devices": devices_tab, "access": access_tab, "log": log_tab, "setup": setup_tab}
    tab = tab if tab in views else "devices"
    on = cfg["enabled"]
    out = ["<!doctype html><html lang=en><head><meta charset=utf-8>"
           "<meta name=viewport content='width=device-width,initial-scale=1'><meta name=color-scheme content='light dark'>"
           f"<title>SSH Bridge</title><style>{CSS}</style></head><body>",
           f"<header><h2>{'🟢 Bridge is on' if on else '🔴 Bridge is off'}</h2>"
           + button("toggle", tab, "Turn off" if on else "Turn on", on) + "</header>"]
    if message:
        out.append(f"<div class='card note'>{esc(message)}</div>")
    out.append(extra)
    for c, cl in cfg["clients"].items():
        for d, until in overrides(cl).items():
            when = "until you stop it" if not until else "until " + time.strftime("%d %b %H:%M", time.localtime(until))
            out.append(f"<div class='card warn'><b>Setup mode: {esc(c)} has full access to "
                       f"{'all unprotected devices' if d == '*' else esc(d)}</b><p class=muted>{when}</p>"
                       + button("stopoverride", tab, "Stop now", client=c, device=d) + "</div>")
    for i, r in pending().items():
        if not r["approved"]:
            out.append(f"<div class='card note'><b>{esc(r['client'])} wants to run on {esc(r['device'])}:</b>"
                       f"<pre>{esc(r['command'])}</pre>" + escaped_note(r['command']) + button("approve", tab, "Approve once", id=i)
                       + button("reject", tab, "Reject", True, id=i) + "</div>")
    links = "".join(f"<a href='./?tab={k}'{' class=on' if k == tab else ''}>{v}</a>" for k, v in TABS)
    out.append(f"<nav>{links}</nav>{views[tab](cfg)}<p><a class=muted href='./?tab={tab}'>Refresh page</a></p></body></html>")
    return "".join(out)


def action(name, f):
    """Performs a change from the interface and returns a message."""
    if name == "installkey":
        d, pw = f.get("device", ""), f.get("password", "")
        dev = load()["devices"].get(d)
        if not (dev and pw and os.path.exists(path("hosts", d))):
            return "Trust the host key and enter the password first."
        return install_key(d, dev, pw)
    with LOCK:
        cfg = load()
        devices, clients = cfg["devices"], cfg["clients"]
        d, c = f.get("device", ""), f.get("client", "")
        msg = "Saved."
        if name == "toggle":
            cfg["enabled"] = not cfg["enabled"]
        elif name == "addclient":
            n = f.get("name", "").strip()
            if not NAME.fullmatch(n) or n in clients:
                return "Invalid or taken name (a-z, 0-9, - and _)."
            token = secrets.token_urlsafe(32)
            clients[n] = {"hash": digest(token), "perms": {}}
            msg = f"Token for {n}, shown only now: {token}  (URL: /c/{token}/mcp)"
        elif name == "delclient":
            clients.pop(c, None)
            drop_pending(client=c)
        elif name == "override" and c in clients:
            hours = f.get("hours", "")
            if (d != "*" and (d not in devices or devices[d].get("protected"))) or hours not in ("1", "8", "24", "0"):
                return "Invalid setup mode request."
            clients[c].setdefault("override", {})[d] = time.time() + int(hours) * 3600 if int(hours) else 0
            audit(client=c, device=d, tool="setup_mode", result="started" if hours == "0" else f"started for {hours} h")
            msg = "Setup mode is on."
        elif name == "stopoverride" and c in clients:
            clients[c].get("override", {}).pop(d, None)
            audit(client=c, device=d, tool="setup_mode", result="stopped")
            msg = "Setup mode is off."
        elif name == "newtoken" and c in clients:
            token = secrets.token_urlsafe(32)
            clients[c]["hash"] = digest(token)
            drop_pending(client=c)
            msg = f"New token for {c}, shown only now: {token}  (URL: /c/{token}/mcp)"
        elif name in ("approve", "reject"):
            items = pending()
            r = items.get(f.get("id", ""))
            if not r:
                return "The request has expired or was already handled."
            if name == "approve":
                r.update(approved=True, time=time.time())
                msg = "Approved. Ask the AI to run the command again."
            else:
                del items[f["id"]]
                msg = "Rejected."
            save_pending(items)
            audit(client=r["client"], device=r["device"], command=r["command"],
                  result="approved" if name == "approve" else "rejected by user")
        elif name == "editdevice" and d in devices:
            host, user, port = (f.get(k, "").strip() for k in ("host", "user", "port"))
            if not (HOST.fullmatch(host) and USER.fullmatch(user) and port.isdigit() and 0 < int(port) < 65536):
                return "Invalid details."
            if (host, int(port)) != (devices[d]["host"], devices[d]["port"]):
                for file in (path("hosts", d), path("hosts", d + ".pending")):
                    if os.path.exists(file):
                        os.remove(file)
            devices[d].update(host=host, user=user, port=int(port), legacy="legacy" in f, protected="protected" in f,
                              own_key="own_key" in f)
            set_own_key(d, "own_key" in f)
            if "protected" in f:
                for cl in clients.values():
                    if cl["perms"].get(d) == 4:
                        cl["perms"][d] = 3
                    cl.get("override", {}).pop(d, None)
            drop_pending(device=d)
        elif name == "perms" and c in clients:
            clients[c]["perms"] = {n: int(f[f"p_{n}"]) for n in devices if f.get(f"p_{n}") in ("1", "2", "3", "4")}
        elif name == "adddevice":
            n, host, user = (f.get(k, "").strip() for k in ("name", "host", "user"))
            port = f.get("port", "22")
            if not (NAME.fullmatch(n) and HOST.fullmatch(host) and USER.fullmatch(user)
                    and port.isdigit() and 0 < int(port) < 65536) or n in devices:
                return "Invalid details or name already taken."
            read, control = PRESETS.get(f.get("preset"), PRESETS["other"])
            devices[n] = {"host": host, "user": user, "port": int(port), "legacy": "legacy" in f, "protected": "protected" in f,
                          "own_key": "own_key" in f, "read": read, "control": control}
            set_own_key(n, False)  # never reuse a key left from an earlier device
            set_own_key(n, "own_key" in f)
            msg = "Device added. No client has access until you grant it."
        elif name == "cmds" and d in devices:
            devices[d].update(read=f.get("read", ""), control=f.get("control", ""))
        elif name == "deldevice" and d in devices:
            del devices[d]
            set_own_key(d, False)
            drop_pending(device=d)
            for cl in clients.values():
                cl["perms"].pop(d, None)
                cl.get("override", {}).pop(d, None)
            if os.path.exists(path("hosts", d)):
                os.remove(path("hosts", d))
        elif name in ("scan", "trust") and d in devices:
            dev = devices[d]
            if name == "scan":
                key = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(dev["port"]), "--", dev["host"]],
                                     capture_output=True, text=True, timeout=40).stdout
                if not key:
                    return "No host key received. Is SSH enabled on the device?"
                with open(path("hosts", d + ".pending"), "w") as out:
                    out.write(key)
                prints = subprocess.run(["ssh-keygen", "-lf", path("hosts", d + ".pending")],
                                        capture_output=True, text=True).stdout
                return ("confirm", d, prints)
            if os.path.exists(path("hosts", d + ".pending")):
                os.replace(path("hosts", d + ".pending"), path("hosts", d))
        else:
            return "Unknown action."
        save(cfg)
        return msg


class Ui(Base):
    def guard(self):
        if self.client_address[0] != INGRESS_IP:  # only through Home Assistant ingress
            self.reply(403)
            return False
        return True

    def show(self, message=""):
        extra = ""
        if isinstance(message, tuple):
            _, d, prints = message
            extra = (f"<div class='card note'><b>Compare with the fingerprint on {esc(d)}:</b><pre>{esc(prints)}</pre>"
                     + button("trust", "devices", "Trust this key", device=d) + "</div>")
            message = ""
        tab = parse_qs(urlsplit(self.path).query).get("tab", ["devices"])[0]
        self.reply(200, page(message, extra, tab).encode(), "text/html; charset=utf-8", [("Cache-Control", "no-store")])

    def do_GET(self):
        if self.guard():
            self.show()

    def do_POST(self):
        if not self.guard():
            return
        fields = {k: v[0] for k, v in parse_qs(self.body()).items()}
        if not secrets.compare_digest(fields.pop("csrf", "").encode(), CSRF.encode()):
            return self.show("The page was out of date, nothing was changed. Try again.")
        self.show(action(urlsplit(self.path).path.rsplit("/", 1)[-1], fields))


def import_devices():
    """Adds devices from the app options. Never changes existing ones and grants no permissions."""
    try:
        with open(path("options.json")) as f:
            wanted = json.load(f).get("devices", [])
    except FileNotFoundError:
        return
    for d in wanted:
        name = d.get("name", "")
        if name in load().get("imported", []):
            continue
        fields = {k: str(d[k]) for k in ("name", "host", "user", "port", "preset") if k in d}
        for flag in ("legacy", "protected", "own_key"):
            if d.get(flag):
                fields[flag] = "on"
        if str(action("adddevice", fields)).startswith("Device added"):
            with LOCK:
                cfg = load()
                cfg.setdefault("imported", []).append(name)
                save(cfg)


def init():
    os.makedirs(path("hosts"), exist_ok=True)
    if not os.path.exists(path("id_ed25519")):
        make_key(path("id_ed25519"), "ssh-brygga")


if __name__ == "__main__":
    os.umask(0o077)
    init()
    import_devices()
    ui = Server(("0.0.0.0", UI_PORT), Ui)
    threading.Thread(target=ui.serve_forever, daemon=True).start()
    Server(("0.0.0.0", MCP_PORT), Mcp).serve_forever()
