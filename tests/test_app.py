"""Run: python3 tests/test_app.py (uses a fake ssh, no real connection)."""
import os, re, sys, tempfile

sys.dont_write_bytecode = True
tmp = tempfile.mkdtemp()
os.mkdir(f"{tmp}/bin")
for tool, body in {"ssh": "echo ran", "ssh-keygen": 'for a; do f=$a; done; echo k > "$f"; echo "ssh-ed25519 TEST" > "$f.pub"'}.items():
    with open(f"{tmp}/bin/{tool}", "w") as out:
        out.write(f"#!/bin/sh\n{body}\n")
    os.chmod(f"{tmp}/bin/{tool}", 0o755)
os.environ.update(PATH=f"{tmp}/bin:{os.environ['PATH']}", DATA_DIR=f"{tmp}/data")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ssh_brygga"))
import app

app.init()
app.action("adddevice", {"name": "tv", "host": "192.0.2.1", "user": "u"})
token = lambda msg: re.search(r": (\S+)  \(", msg)[1]
first = token(app.action("addclient", {"name": "ai"}))
level = lambda n: app.action("perms", {"client": "ai", "p_tv": str(n)})
shell = lambda cmd="id": app.call_tool("ai", "run_shell", {"device": "tv", "command": cmd})
ident = lambda: next(iter(app.pending()))

level(2)
assert shell()[0].startswith("Denied") and not app.pending()
level(3)
assert shell()[0].startswith("Waiting") and shell()[0].startswith("Waiting") and len(app.pending()) == 1
assert "wants to run on tv" in app.page()
app.action("approve", {"id": ident()})
assert shell("id; rm x")[0].startswith("Waiting")  # different command
assert shell() == ("exit: 0\nran\n", False)
assert shell()[0].startswith("Waiting")  # valid only once
app.action("approve", {"id": [i for i, r in app.pending().items() if r["command"] == "id"][0]})
level(2)
assert shell()[0].startswith("Denied")  # a lowered level beats an approval
level(3)
app.APPROVAL_TTL = 0
assert not app.pending()
app.APPROVAL_TTL = 600
assert shell("a\u202eb")[0].startswith("Denied")
level(4)
assert shell("uname") == ("exit: 0\nran\n", False)

second = token(app.action("newtoken", {"client": "ai"}))
client = app.load()["clients"]["ai"]
assert client["hash"] == app.digest(second) != app.digest(first) and client["perms"] == {"tv": 4}

open(app.path("hosts", "tv"), "w").write("k")
app.action("editdevice", {"device": "tv", "host": "192.0.2.1", "user": "v", "port": "22"})
assert os.path.exists(app.path("hosts", "tv"))
app.action("editdevice", {"device": "tv", "host": "192.0.2.2", "user": "v", "port": "22"})
assert not os.path.exists(app.path("hosts", "tv"))
assert app.action("editdevice", {"device": "tv", "host": "-x", "user": "v", "port": "22"}).startswith("Invalid")
level(3)
shell("uptime")
# setup mode
level(0)
assert shell()[0].startswith("Denied")
app.action("override", {"client": "ai", "device": "*", "hours": "1"})
assert shell("apt update") == ("exit: 0\nran\n", False)
assert "full (no asking)" in app.call_tool("ai", "list_devices", {})[0]
assert "Setup mode: ai has full access to all unprotected devices" in app.page()
assert app.load()["clients"]["ai"]["perms"] == {}
app.action("stopoverride", {"client": "ai", "device": "*"})
assert shell()[0].startswith("Denied")
app.action("override", {"client": "ai", "device": "tv", "hours": "1"})
real = app.time.time
app.time.time = lambda: real() + 3601
assert shell()[0].startswith("Denied")  # expired
app.time.time = real
assert app.action("override", {"client": "ai", "device": "nope", "hours": "1"}).startswith("Invalid")
app.action("stopoverride", {"client": "ai", "device": "tv"})
level(3)

# protected devices
level(4)
app.action("override", {"client": "ai", "device": "*", "hours": "1"})
edit = {"device": "tv", "host": app.load()["devices"]["tv"]["host"], "user": "v", "port": "22"}
app.action("editdevice", {**edit, "protected": "on"})
assert app.load()["clients"]["ai"]["perms"]["tv"] == 3
assert shell("reboot")[0].startswith("Waiting")
level(4)
assert shell("halt")[0].startswith("Waiting")  # clamped even if 4 is posted
assert app.action("override", {"client": "ai", "device": "tv", "hours": "1"}).startswith("Invalid")
app.action("stopoverride", {"client": "ai", "device": "*"})
app.action("editdevice", edit)

# full command in the log, bounded output, timeout
level(4)
assert shell("true " + "#" * 900 + " TAIL")[1] is False
assert " TAIL" in open(app.path("audit.jsonl")).read()
def fake(body):
    with open(f"{tmp}/bin/ssh", "w") as out:
        out.write(f"#!/bin/sh\n{body}\n")
dev = app.load()["devices"]["tv"]
fake("head -c 5000000 /dev/zero")
code, output = app.run_ssh("tv", dev, "x")
assert code == 0 and output.endswith("[output truncated]") and len(output) < app.OUTPUT_LIMIT + 50
fake("exec sleep 30")
assert app.run_ssh("tv", dev, "x", timeout=1) == ("timeout", "")
fake("echo ran")
app.LOG_LIMIT = 10
app.audit(client="ai", result=0)
assert os.path.exists(app.path("audit.jsonl.1"))
app.LOG_LIMIT = 5_000_000
level(3)

# unloggable commands, log flooding, approval display
level(4)
for bad in ("echo hi #\udcff", "a\0b"):
    assert shell(bad)[0].startswith("Denied")
assert "udcff" in open(app.path("denied.jsonl")).read()
shell("echo KEEPME")
level(0)
for _ in range(200):
    app.call_tool("ai", "run_shell", {"device": "tv", "command": "x" * 90000})
assert "KEEPME" in app.page(tab="log")
assert os.path.getsize(app.path("denied.jsonl")) < 20_000
entries = [l for l in open(app.path("audit.jsonl")) if "KEEPME" in l]
assert '"running"' in entries[0] and '"result": 0' in entries[1]
level(3)
shell("cat \u0456d")
assert "\\u{0456}d" in app.page()

# web: CSRF, bad input, connection limit
import json, socket, threading, urllib.error, urllib.parse, urllib.request
app.INGRESS_IP = "127.0.0.1"
def serve(handler):
    server = app.Server(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"
ui, url = serve(app.Ui)
post = lambda data: urllib.request.urlopen(url + "/toggle", urllib.parse.urlencode(data).encode()).read().decode()
assert "nothing was changed" in post({}) and app.load()["enabled"]
assert "nothing was changed" in post({"csrf": "\u00e5"})
post({"csrf": app.CSRF})
assert not app.load()["enabled"]
post({"csrf": app.CSRF})
mcp, url = serve(app.Mcp)
good = token(app.action("newtoken", {"client": "ai"}))
def status(body):
    try:
        return urllib.request.urlopen(f"{url}/c/{good}/mcp", json.dumps(body).encode()).status
    except urllib.error.HTTPError as e:
        return e.code
assert status({"id": 1, "method": "tools/call", "params": [1]}) == 400
assert status({"id": 1, "method": "ping"}) == 200
idle = [socket.create_connection(("127.0.0.1", mcp.server_port)) for _ in range(16)]
extra_conn = socket.create_connection(("127.0.0.1", mcp.server_port))
extra_conn.settimeout(5)
assert extra_conn.recv(1) == b""  # closed at once
for conn in idle + [extra_conn]:
    conn.close()

# own key per device
app.action("adddevice", {"name": "pc", "host": "192.0.2.7", "user": "u", "own_key": "on"})
pc = lambda: app.load()["devices"]["pc"]
assert os.path.exists(app.path("keys", "pc")) and app.key_file("pc", pc()) == app.path("keys", "pc")
fake('printf "%s " "$@"')
assert app.path("keys", "pc") in app.run_ssh("pc", pc(), "x")[1]
assert "Own key" in app.page() and "Shared key" in app.page()
app.action("editdevice", {"device": "pc", "host": "192.0.2.7", "user": "u", "port": "22"})
assert not os.path.exists(app.path("keys", "pc")) and app.key_file("pc", pc()) == app.path("id_ed25519")
app.action("editdevice", {"device": "pc", "host": "192.0.2.7", "user": "u", "port": "22", "own_key": "on"})
assert os.path.exists(app.path("keys", "pc.pub"))
app.action("deldevice", {"device": "pc"})
assert not os.path.exists(app.path("keys", "pc"))
fake("echo ran")

for tab, _ in app.TABS:
    assert f"href='./?tab={tab}' class=on" in app.page(tab=tab)
    open(f"{os.environ.get('SHOTS', tmp)}/{tab}.html", "w").write(app.page(tab=tab))
open(app.path("audit.jsonl"), "a").write('{"tid": "x", "klient": "gammal", "resultat": "nekad"}\n')
assert "gammal" in app.page(tab="log")
print("all tests passed")
