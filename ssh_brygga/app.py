#!/usr/bin/env python3
"""SSH-brygga: MCP-server med rattigheter per klient och enhet. Bara standardbiblioteket."""
import hashlib, html, json, os, re, secrets, subprocess, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

DATA = os.environ.get("DATA_DIR", "/data")
INGRESS_IP = os.environ.get("INGRESS_IP", "172.30.32.2")
MCP_PORT = int(os.environ.get("MCP_PORT", "8722"))
UI_PORT = int(os.environ.get("UI_PORT", "8099"))
LEVELS = ["ingen", "läsa", "styra", "full (fråga först)", "full (utan fråga)"]
APPROVAL_TTL = 600  # sekunder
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


def pending():
    """Förfrågningar om godkännande som inte har gått ut."""
    try:
        with open(path("pending.json")) as f:
            items = json.load(f)
    except FileNotFoundError:
        return {}
    return {i: r for i, r in items.items() if time.time() - r["tid"] < APPROVAL_TTL}


def save_pending(items):
    with open(path("pending.tmp"), "w") as f:
        json.dump(items, f)
    os.replace(path("pending.tmp"), path("pending.json"))


def drop_pending(**match):
    save_pending({i: r for i, r in pending().items() if any(r[k] != v for k, v in match.items())})


def approval(client, device, command):
    """None om kommandot är godkänt (gäller en gång), annars svaret till AI:n."""
    if len(command) > 2000 or any(not c.isprintable() and c not in "\n\t" for c in command):
        return "Nekad: för långt kommando eller dolda tecken."
    with LOCK:
        items = pending()
        wanted = (client, device, command)
        i = next((i for i, r in items.items() if (r["klient"], r["enhet"], r["kommando"]) == wanted), None)
        if i and items[i]["godkänd"]:
            del items[i]
            save_pending(items)
            return None
        if not i:
            if sum(r["klient"] == client for r in items.values()) >= 5:
                return "Nekad: för många förfrågningar väntar redan."
            items[secrets.token_hex(8)] = {"klient": client, "enhet": device, "kommando": command,
                                           "tid": time.time(), "godkänd": False}
            save_pending(items)
            audit(klient=client, enhet=device, kommando=command, resultat="väntar på godkännande")
    return ("Väntar på godkännande. Be användaren godkänna i SSH-bryggans gränssnitt och anropa sedan "
            "run_shell igen med exakt samma kommando, inom 10 minuter.")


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


def install_key(name, dev, password):
    """Lägger in bryggans publika nyckel med ett engångslösenord. Lösenordet sparas eller loggas inte."""
    with open(path("id_ed25519.pub")) as f:
        key = f.read().strip()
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
        return "Inget svar från enheten."
    if r.returncode:
        return "Nyckeln lades inte in: " + r.stderr.strip()[-300:]
    code, output = run_ssh(name, dev, "echo ok")
    audit(klient="ui", enhet=name, verktyg="install_key", resultat=code)
    if code:
        return "Nyckeln är inlagd, men inloggning med den misslyckades: " + output.strip()[-300:]
    return "Klart. Bryggan loggar nu in med nyckel."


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
    {"name": "run_shell", "description": "Kör valfritt kommando. Kräver nivån full. Kan kräva att användaren godkänner först; anropa då igen med samma kommando.",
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
    if tool == "run_shell" and level < 4:
        answer = approval(client, device, command)
        if answer:
            return answer, True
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
                             "serverInfo": {"name": "ssh-brygga", "version": "0.4.0"}}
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


CSS = """
:root{--bg:#f4f5f7;--card:#fff;--text:#1c1c1e;--muted:#5f6368;--line:#d9dce1;--accent:#0277bd;--danger:#c62828}
@media(prefers-color-scheme:dark){:root{--bg:#111315;--card:#1d1f23;--text:#eceef1;--muted:#a6abb3;--line:#383c43;--accent:#29a3e8;--danger:#ff6b6b}}
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0 auto;max-width:640px;padding:12px;background:var(--bg);color:var(--text);font:16px/1.4 system-ui,sans-serif}
h2{font-size:1.05rem;margin:24px 0 8px}
.card,details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin:10px 0}
details details{margin:10px 0 0;padding:10px}
summary{cursor:pointer;font-weight:600}
input,select,textarea,button{font:inherit;color:var(--text);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;width:100%;margin:4px 0}
input[type=checkbox]{width:auto;margin-right:8px}
button{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;cursor:pointer}
button.quiet{background:transparent;color:var(--danger);border-color:var(--line)}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px}
.row select{width:65%}
.muted{color:var(--muted);font-size:.9rem}
.note{border-color:var(--accent);overflow-wrap:anywhere}
pre,textarea{font-family:monospace;font-size:.85rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0}
"""


def danger(action, label, **hidden):
    return form(action, f"<button class=quiet>{label}</button>", **hidden)


def page(message="", extra=""):
    cfg = load()
    with open(path("id_ed25519.pub")) as f:
        pub = f.read().strip()
    on = cfg["enabled"]
    out = ["<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>",
           f"<style>{CSS}</style>"]
    if message:
        out.append(f"<div class='card note'>{esc(message)}</div>")
    out.append(extra)
    for i, r in pending().items():
        if not r["godkänd"]:
            out.append(f"<div class='card note'><b>{esc(r['klient'])} vill köra på {esc(r['enhet'])}:</b>"
                       f"<pre>{esc(r['kommando'])}</pre>" + form("approve", "<button>Godkänn en gång</button>", id=i)
                       + danger("reject", "Neka", id=i) + "</div>")
    out.append(f"<div class=card><b>{'🟢 Bryggan är på' if on else '🔴 Bryggan är avstängd'}</b>"
               + form("toggle", f"<button{' class=quiet' if on else ''}>{'Stäng av' if on else 'Slå på'}</button>") + "<a href='./'>Uppdatera sidan</a></div>")

    out.append("<h2>Enheter</h2>")
    if not cfg["devices"]:
        out.append("<p class=muted>Inga enheter än.</p>")
    for d, dev in cfg["devices"].items():
        trusted = os.path.exists(path("hosts", d))
        out.append(f"<details{'' if trusted else ' open'}><summary>{'✅' if trusted else '⚠️'} {esc(d)}</summary>"
                   f"<p class=muted>{esc(dev['user'])}@{esc(dev['host'])}:{dev['port']}</p>"
                   + ("" if trusted else form("scan", "<button>Hämta värdnyckel</button>", device=d))
                   + ("<details><summary>Lägg in SSH-nyckeln</summary>" + form(
                       "installkey", "<p class=muted>Lösenordet används en gång och sparas inte. Fungerar på Linux, inte Windows.</p>"
                       "<input type=password name=password placeholder='Enhetens SSH-lösenord' required autocomplete=off>"
                       "<button>Lägg in nyckeln</button>", device=d) + "</details>" if trusted else "")
                   + "<details><summary>Redigera</summary>" + form(
                       "editdevice", f"<label>IP eller värdnamn<input name=host value='{esc(dev['host'])}' required></label>"
                       f"<label>SSH-användare<input name=user value='{esc(dev['user'])}' required></label>"
                       f"<label>Port<input name=port type=number value={int(dev['port'])}></label>"
                       f"<label><input type=checkbox name=legacy{' checked' if dev.get('legacy') else ''}>Äldre SSH (ssh-rsa)</label>"
                       "<p class=muted>Ändrad adress eller port kräver ny värdnyckel.</p><button>Spara enhet</button>",
                       device=d) + "</details>"
                   + "<details><summary>Kommandon</summary>"
                   + form("cmds", "<p class=muted>Ett per rad: namn = kommando</p>"
                                  f"<label>Läsa<textarea name=read rows=4>{esc(dev['read'])}</textarea></label>"
                                  f"<label>Styra<textarea name=control rows=4>{esc(dev['control'])}</textarea></label>"
                                  "<button>Spara kommandon</button>", device=d)
                   + "</details>" + danger("deldevice", "Ta bort enhet", device=d) + "</details>")
    opts = "".join(f"<option>{p}</option>" for p in PRESETS)
    out.append("<details><summary>＋ Ny enhet</summary>" + form(
        "adddevice", "<input name=name placeholder='Namn, t.ex. nas' required autocapitalize=none>"
        "<input name=host placeholder='IP eller värdnamn' required autocapitalize=none>"
        "<input name=user placeholder='SSH-användare' required autocapitalize=none>"
        f"<label>Port<input name=port type=number value=22></label><label>Typ<select name=preset>{opts}</select></label>"
        "<label><input type=checkbox name=legacy>Äldre SSH (ssh-rsa)</label>"
        "<button>Lägg till enhet</button>") + "</details>")
    out.append("<details><summary>Publik SSH-nyckel</summary><p class=muted>Lägg in på varje enhet. Tryck i rutan för att markera allt.</p>"
               f"<textarea readonly rows=4 onclick='this.select()'>{esc(pub)}</textarea></details>")

    out.append("<h2>AI-klienter och rättigheter</h2>")
    for c, cl in cfg["clients"].items():
        rows = ""
        for d in cfg["devices"]:
            cur = cl["perms"].get(d, 0)
            choices = "".join(f"<option value={i}{' selected' if i == cur else ''}>{l}</option>"
                              for i, l in enumerate(LEVELS))
            rows += f'<label class=row><span>{esc(d)}</span><select name="p_{esc(d)}">{choices}</select></label>'
        out.append(f"<details open><summary>{esc(c)}</summary>"
                   + (form("perms", rows + "<button>Spara rättigheter</button>", client=c) if rows
                      else "<p class=muted>Lägg till en enhet först.</p>")
                   + form("newtoken", "<button class=quiet>Ny token (den gamla slutar gälla)</button>", client=c)
                   + danger("delclient", "Ta bort klient", client=c) + "</details>")
    out.append("<details><summary>＋ Ny klient</summary>" + form(
        "addclient", "<input name=name placeholder='t.ex. claude eller lokal' required autocapitalize=none>"
                     "<button>Lägg till klient</button>") + "</details>")

    log = ""
    if os.path.exists(path("audit.jsonl")):
        with open(path("audit.jsonl")) as f:
            log = "".join(reversed(f.readlines()[-30:]))
    out.append(f"<h2>Logg</h2><div class=card><pre>{esc(log) or 'Inget än.'}</pre></div>")
    return "".join(out)


def action(name, f):
    """Utför en ändring från gränssnittet och returnerar ett meddelande."""
    if name == "installkey":
        d, pw = f.get("device", ""), f.get("password", "")
        dev = load()["devices"].get(d)
        if not (dev and pw and os.path.exists(path("hosts", d))):
            return "Godkänn värdnyckeln och ange lösenordet först."
        return install_key(d, dev, pw)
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
            drop_pending(klient=c)
        elif name == "newtoken" and c in clients:
            token = secrets.token_urlsafe(32)
            clients[c]["hash"] = digest(token)
            drop_pending(klient=c)
            msg = f"Ny token för {c}, visas bara nu: {token}  (URL: /c/{token}/mcp)"
        elif name in ("approve", "reject"):
            items = pending()
            r = items.get(f.get("id", ""))
            if not r:
                return "Förfrågan har gått ut eller är redan hanterad."
            if name == "approve":
                r.update(godkänd=True, tid=time.time())
                msg = "Godkänt. Be AI:n köra kommandot igen."
            else:
                del items[f["id"]]
                msg = "Nekat."
            save_pending(items)
            audit(klient=r["klient"], enhet=r["enhet"], kommando=r["kommando"],
                  resultat="godkänd" if name == "approve" else "nekad av användaren")
        elif name == "editdevice" and d in devices:
            host, user, port = (f.get(k, "").strip() for k in ("host", "user", "port"))
            if not (HOST.fullmatch(host) and USER.fullmatch(user) and port.isdigit() and 0 < int(port) < 65536):
                return "Ogiltiga uppgifter."
            if (host, int(port)) != (devices[d]["host"], devices[d]["port"]):
                for file in (path("hosts", d), path("hosts", d + ".pending")):
                    if os.path.exists(file):
                        os.remove(file)
            devices[d].update(host=host, user=user, port=int(port), legacy="legacy" in f)
            drop_pending(enhet=d)
        elif name == "perms" and c in clients:
            clients[c]["perms"] = {n: int(f[f"p_{n}"]) for n in devices if f.get(f"p_{n}") in ("1", "2", "3", "4")}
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
            drop_pending(enhet=d)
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
            extra = (f"<div class='card note'><b>Jämför fingeravtrycket med det på {esc(d)}:</b><pre>{esc(prints)}</pre>"
                     + form("trust", "<button>Lita på nyckeln</button>", device=d) + "</div>")
            message = ""
        self.reply(200, page(message, extra).encode(), "text/html; charset=utf-8", [("Cache-Control", "no-store")])

    def do_GET(self):
        if self.guard():
            self.show()

    def do_POST(self):
        if not self.guard():
            return
        fields = {k: v[0] for k, v in parse_qs(self.body()).items()}
        self.show(action(self.path.rsplit("/", 1)[-1], fields))


def import_devices():
    """Lägger till enheter från appens konfiguration. Ändrar aldrig befintliga och ger inga rättigheter."""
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
        if d.get("legacy"):
            fields["legacy"] = "on"
        if "tillagd" in action("adddevice", fields):
            with LOCK:
                cfg = load()
                cfg.setdefault("imported", []).append(name)
                save(cfg)


def init():
    os.makedirs(path("hosts"), exist_ok=True)
    if not os.path.exists(path("id_ed25519")):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ssh-brygga",
                        "-f", path("id_ed25519")], check=True)


if __name__ == "__main__":
    os.umask(0o077)
    init()
    import_devices()
    ui = ThreadingHTTPServer(("0.0.0.0", UI_PORT), Ui)
    threading.Thread(target=ui.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", MCP_PORT), Mcp).serve_forever()
