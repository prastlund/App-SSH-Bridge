#!/usr/bin/env python3
"""SSH-brygga: MCP-server med rattigheter per klient och enhet. Bara standardbiblioteket."""
import hashlib, html, json, os, re, secrets, subprocess, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

DATA = os.environ.get("DATA_DIR", "/data")
INGRESS_IP = os.environ.get("INGRESS_IP", "172.30.32.2")
MCP_PORT = int(os.environ.get("MCP_PORT", "8722"))
UI_PORT = int(os.environ.get("UI_PORT", "8099"))
LEVELS = ["ingen", "läsa", "styra", "full"]
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._\\-]{0,63}")
LOCK = threading.RLock()
# (läskommandon, styrkommandon) som förslag för nya enheter
PRESETS = {
    "linux": ("status = uptime; df -h; free -h", ""),
    "windows": ("status = systeminfo\ndiskar = powershell -NoProfile -Command Get-PSDrive", ""),
    "unifi": ("status = uptime; df -h", ""),
    "webos": ("status = uptime; df -h", ""),
    "annan": ("status = uptime", ""),
}


def path(*p):
    return os.path.join(DATA, *p)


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


def audit(**entry):
    with LOCK, open(path("audit.jsonl"), "a") as f:
        f.write(json.dumps({"tid": time.strftime("%F %T"), **entry}, ensure_ascii=False) + "\n")


def commands(text):
    """Rader på formen 'namn = kommando'."""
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


def run_ssh(name, dev, command):
    args = ["ssh", "-F", "/dev/null", "-i", path("id_ed25519"), "-p", str(dev["port"]),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + path("hosts", name)]
    if dev.get("legacy"):
        args += ["-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa"]
    args += ["-l", dev["user"], "--", dev["host"], command]
    with tempfile.TemporaryFile() as out:
        try:
            code = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=out,
                                  stderr=subprocess.STDOUT, timeout=60).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        out.seek(0)
        return code, out.read(20000).decode(errors="replace")


TOOLS = [
    {"name": "list_devices", "description": "Enheter du har tillgång till, din nivå och namngivna kommandon.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "run_named", "description": "Kör ett namngivet kommando på en enhet.",
     "inputSchema": {"type": "object", "properties": {"device": {"type": "string"}, "name": {"type": "string"}},
                     "required": ["device", "name"]}},
    {"name": "run_shell", "description": "Kör valfritt kommando. Kräver nivån full på enheten.",
     "inputSchema": {"type": "object", "properties": {"device": {"type": "string"}, "command": {"type": "string"}},
                     "required": ["device", "command"]}},
]


def call_tool(client, tool, args):
    """Returnerar (text, fel). Läser konfigurationen på nytt så att ändringar slår direkt."""
    cfg = load()
    perms = cfg["clients"].get(client, {}).get("perms", {})
    if tool == "list_devices":
        return json.dumps({n: {"nivå": LEVELS[perms[n]], "kommandon": list(allowed(d, perms[n]))}
                           for n, d in cfg["devices"].items() if perms.get(n)}, ensure_ascii=False), False
    device = str(args.get("device", ""))
    dev, level = cfg["devices"].get(device), perms.get(device, 0)
    command = None
    if dev and level and tool == "run_named":
        command = allowed(dev, level).get(str(args.get("name", "")))
    elif dev and level >= 3 and tool == "run_shell":
        command = str(args.get("command", "")) or None
    if command is None:
        audit(klient=client, enhet=device, verktyg=tool, resultat="nekad",
              begärt=str(args.get("name") or args.get("command") or "")[:500])
        return "Nekad: saknar rättighet, eller så finns inte enheten/kommandot.", True
    code, output = run_ssh(device, dev, command)
    audit(klient=client, enhet=device, verktyg=tool, kommando=command[:500], resultat=code)
    return f"exit: {code}\n{output}", code != 0


class Base(BaseHTTPRequestHandler):
    timeout = 90

    def log_message(self, *a):  # sökvägen kan innehålla en token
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
            raise ValueError("för stor förfrågan")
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
        if self.headers.get("Origin"):  # inga anrop direkt från webbläsare
            return self.reply(403)
        client = self.client()
        if not client:
            return self.reply(401)
        if not load()["enabled"]:
            return self.reply(503, b"Bryggan ar avstangd")
        try:
            msg = json.loads(self.body())
            method, mid, params = msg["method"], msg.get("id"), msg.get("params") or {}
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply(400)
        if mid is None:
            return self.reply(202)
        res = {"jsonrpc": "2.0", "id": mid}
        if method == "initialize":
            res["result"] = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                             "capabilities": {"tools": {}},
                             "serverInfo": {"name": "ssh-brygga", "version": "0.1.0"}}
        elif method == "ping":
            res["result"] = {}
        elif method == "tools/list":
            res["result"] = {"tools": TOOLS}
        elif method == "tools/call":
            text, err = call_tool(client, params.get("name"), params.get("arguments") or {})
            res["result"] = {"content": [{"type": "text", "text": text}], "isError": err}
        else:
            res["error"] = {"code": -32601, "message": "Okänd metod"}
        self.reply(200, json.dumps(res).encode(), "application/json")


def esc(s):
    return html.escape(str(s), quote=True)


def form(action, inner, **hidden):
    h = "".join(f'<input type=hidden name="{k}" value="{esc(v)}">' for k, v in hidden.items())
    return f'<form method=post action="{action}">{h}{inner}</form>'


def page(message=""):
    cfg = load()
    with open(path("id_ed25519.pub")) as f:
        pub = f.read().strip()
    out = ["<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
           "<style>body{font-family:sans-serif;max-width:700px;margin:auto;padding:12px}"
           "input,select,textarea,button{font:inherit;margin:3px 0;max-width:100%}textarea{width:100%}"
           "section{border-top:1px solid #ccc;padding:8px 0}code{word-break:break-all}</style>",
           "<h2>SSH-brygga</h2>"]
    if message:
        out.append(f"<section><b>{esc(message)}</b></section>")
    on = cfg["enabled"]
    out.append(form("toggle", f"<button>{'Stäng av bryggan' if on else 'Slå på bryggan'}</button>"))
    out.append(f"<section>Lägg in denna publika nyckel på varje enhet:<br><code>{esc(pub)}</code></section>")

    out.append("<h3>Rättigheter</h3>")
    if not cfg["clients"]:
        out.append("<p>Lägg till en AI-klient nedan.</p>")
    for c, cl in cfg["clients"].items():
        rows = ""
        for d in cfg["devices"]:
            cur = cl["perms"].get(d, 0)
            opts = "".join(f"<option value={i}{' selected' if i == cur else ''}>{l}</option>"
                           for i, l in enumerate(LEVELS))
            rows += f'<div>{esc(d)}: <select name="p_{esc(d)}">{opts}</select></div>'
        out.append(f"<section><b>{esc(c)}</b>" + form("perms", rows + "<button>Spara</button>", client=c)
                   + form("delclient", "<button>Ta bort klient</button>", client=c) + "</section>")
    out.append(form("addclient", "<input name=name placeholder='t.ex. claude eller lokal' required> "
                                 "<button>Lägg till klient</button>"))

    out.append("<h3>Enheter</h3>")
    for d, dev in cfg["devices"].items():
        trusted = os.path.exists(path("hosts", d))
        out.append(f"<section><b>{esc(d)}</b> {esc(dev['user'])}@{esc(dev['host'])}:{dev['port']}<br>"
                   + ("Värdnyckel godkänd" if trusted else form("scan", "<button>Hämta värdnyckel</button>", device=d))
                   + "<details><summary>Kommandon</summary>"
                   + form("cmds", f"Läsa (namn = kommando)<textarea name=read rows=4>{esc(dev['read'])}</textarea>"
                                  f"Styra<textarea name=control rows=4>{esc(dev['control'])}</textarea>"
                                  "<button>Spara</button>", device=d)
                   + "</details>" + form("deldevice", "<button>Ta bort enhet</button>", device=d) + "</section>")
    opts = "".join(f"<option>{p}</option>" for p in PRESETS)
    out.append("<section><b>Ny enhet</b>" + form(
        "adddevice", "<input name=name placeholder=Namn required><br><input name=host placeholder='IP eller värdnamn' required>"
        "<br><input name=user placeholder=Användare required><br><input name=port type=number value=22><br>"
        f"Typ <select name=preset>{opts}</select><br><label><input type=checkbox name=legacy> Äldre SSH (ssh-rsa)</label>"
        "<br><button>Lägg till enhet</button>") + "</section>")

    out.append("<h3>Logg</h3><pre style='white-space:pre-wrap'>")
    if os.path.exists(path("audit.jsonl")):
        with open(path("audit.jsonl")) as f:
            out.append(esc("".join(f.readlines()[-30:])))
    out.append("</pre>")
    return "".join(out)


def action(name, f):
    """Utför en ändring från gränssnittet och returnerar ett meddelande."""
    with LOCK:
        cfg = load()
        devices, clients = cfg["devices"], cfg["clients"]
        d, c = f.get("device", ""), f.get("client", "")
        msg = "Sparat."
        if name == "toggle":
            cfg["enabled"] = not cfg["enabled"]
        elif name == "addclient":
            n = f.get("name", "").strip()
            if not NAME.fullmatch(n) or n in clients:
                return "Ogiltigt eller upptaget namn (a-z, 0-9, - och _)."
            token = secrets.token_urlsafe(32)
            clients[n] = {"hash": digest(token), "perms": {}}
            msg = f"Token för {n}, visas bara nu: {token}  (URL: /c/{token}/mcp)"
        elif name == "delclient":
            clients.pop(c, None)
        elif name == "perms" and c in clients:
            clients[c]["perms"] = {n: int(f[f"p_{n}"]) for n in devices if f.get(f"p_{n}") in ("1", "2", "3")}
        elif name == "adddevice":
            n, host, user = (f.get(k, "").strip() for k in ("name", "host", "user"))
            port = f.get("port", "22")
            if not (NAME.fullmatch(n) and HOST.fullmatch(host) and USER.fullmatch(user)
                    and port.isdigit() and 0 < int(port) < 65536) or n in devices:
                return "Ogiltiga uppgifter eller upptaget namn."
            read, control = PRESETS.get(f.get("preset"), PRESETS["annan"])
            devices[n] = {"host": host, "user": user, "port": int(port), "legacy": "legacy" in f,
                          "read": read, "control": control}
            msg = "Enheten är tillagd. Inga klienter har åtkomst förrän du ger den."
        elif name == "cmds" and d in devices:
            devices[d].update(read=f.get("read", ""), control=f.get("control", ""))
        elif name == "deldevice" and d in devices:
            del devices[d]
            for cl in clients.values():
                cl["perms"].pop(d, None)
            if os.path.exists(path("hosts", d)):
                os.remove(path("hosts", d))
        elif name in ("scan", "trust") and d in devices:
            dev = devices[d]
            if name == "scan":
                key = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(dev["port"]), "--", dev["host"]],
                                     capture_output=True, text=True, timeout=40).stdout
                if not key:
                    return "Fick ingen värdnyckel. Är SSH påslaget på enheten?"
                with open(path("hosts", d + ".pending"), "w") as out:
                    out.write(key)
                prints = subprocess.run(["ssh-keygen", "-lf", path("hosts", d + ".pending")],
                                        capture_output=True, text=True).stdout
                return ("confirm", d, prints)
            if os.path.exists(path("hosts", d + ".pending")):
                os.replace(path("hosts", d + ".pending"), path("hosts", d))
        else:
            return "Okänd åtgärd."
        save(cfg)
        return msg


class Ui(Base):
    def guard(self):
        if self.client_address[0] != INGRESS_IP:  # bara via Home Assistants ingress
            self.reply(403)
            return False
        return True

    def show(self, message=""):
        extra = ""
        if isinstance(message, tuple):
            _, d, prints = message
            extra = (f"<section><b>Jämför fingeravtrycket med det på {esc(d)}:</b><pre style='white-space:pre-wrap'>"
                     f"{esc(prints)}</pre>" + form("trust", "<button>Lita på nyckeln</button>", device=d) + "</section>")
            message = ""
        self.reply(200, (page(message) + extra if not extra else page().replace("</h2>", "</h2>" + extra, 1)).encode(),
                   "text/html; charset=utf-8", [("Cache-Control", "no-store")])

    def do_GET(self):
        if self.guard():
            self.show()

    def do_POST(self):
        if not self.guard():
            return
        fields = {k: v[0] for k, v in parse_qs(self.body()).items()}
        self.show(action(self.path.rsplit("/", 1)[-1], fields))


def init():
    os.makedirs(path("hosts"), exist_ok=True)
    if not os.path.exists(path("id_ed25519")):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ssh-brygga",
                        "-f", path("id_ed25519")], check=True)


if __name__ == "__main__":
    os.umask(0o077)
    init()
    ui = ThreadingHTTPServer(("0.0.0.0", UI_PORT), Ui)
    threading.Thread(target=ui.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", MCP_PORT), Mcp).serve_forever()
