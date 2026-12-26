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
assert "Setup mode: ai has full access to all devices" in app.page()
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

for tab, _ in app.TABS:
    assert f"href='./?tab={tab}' class=on" in app.page(tab=tab)
    open(f"{os.environ.get('SHOTS', tmp)}/{tab}.html", "w").write(app.page(tab=tab))
open(app.path("audit.jsonl"), "a").write('{"tid": "x", "klient": "gammal", "resultat": "nekad"}\n')
assert "gammal" in app.page(tab="log")
print("all tests passed")
