"""Kör: python3 tests/test_app.py (använder låtsas-ssh, ingen riktig anslutning)."""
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
assert shell()[0].startswith("Nekad") and not app.pending()
level(3)
assert shell()[0].startswith("Väntar") and shell()[0].startswith("Väntar") and len(app.pending()) == 1
assert "vill köra på tv" in app.page()
app.action("approve", {"id": ident()})
assert shell("id; rm x")[0].startswith("Väntar")  # annat kommando
assert shell() == ("exit: 0\nran\n", False)
assert shell()[0].startswith("Väntar")  # gäller bara en gång
app.action("approve", {"id": [i for i, r in app.pending().items() if r["kommando"] == "id"][0]})
level(2)
assert shell()[0].startswith("Nekad")  # sänkt nivå går före godkännande
level(3)
app.APPROVAL_TTL = 0
assert not app.pending()
app.APPROVAL_TTL = 600
assert shell("a\u202eb")[0].startswith("Nekad")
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
assert app.action("editdevice", {"device": "tv", "host": "-x", "user": "v", "port": "22"}).startswith("Ogiltiga")
level(3)
shell("uptime")
if os.environ.get("SHOT"):
    open(os.environ["SHOT"], "w").write(app.page())
print("alla tester godkända")
