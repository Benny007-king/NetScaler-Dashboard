"""Permission levels (read / write / owner), local and directory accounts, the
DNS setting and the external address of a virtual server.

    python tests/test_access.py
"""
import json
import os
import sys
import tempfile
import time

os.environ.update(DATA_DIR=tempfile.mkdtemp(), APP_SSL="0", SYSLOG_PORT="0", SECURITY_POLL_SECS="0", HA_POLL_SECS="0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import access  # noqa: E402

bad = 0


def check(cond, what, extra=None):
    global bad
    print(("ok   " if cond else "FAIL ") + what + ("" if cond or extra is None else f"  -> {extra}"))
    bad += not cond


# ------------------------------------------------------------------ the rules
cfg = access.clean({"local_users": [{"username": "rita", "password_hash": "x", "role": "read"},
                                    {"username": "RITA", "password_hash": "y", "role": "owner"},
                                    {"username": "bad name;", "password_hash": "x", "role": "read"},
                                    {"username": "wil", "password_hash": "x", "role": "write"}],
                    "local_groups": [{"name": "ops", "role": "write", "members": ["rita", "ghost"]}],
                    "ldap_users": [{"username": "dana", "role": "owner"}],
                    "ldap_groups": [{"group": "CN=NS-Read,OU=Groups,DC=corp,DC=example,DC=com", "role": "read"},
                                    {"group": "bad)(group", "role": "owner"}],
                    "ldap_default_role": "none"})
check([u["username"] for u in cfg["local_users"]] == ["rita", "wil"], "clean: duplicates (any case) and bad names dropped")
check(cfg["local_groups"][0]["members"] == ["rita"], "clean: group members must be local users")
check(len(cfg["ldap_groups"]) == 1, "clean: a group with LDAP filter characters is dropped")
check(access.local_role(cfg, "RITA") == "write", "a local user gets the higher of its own and its groups' levels")
check(access.local_role(cfg, "nobody") == "none", "an unknown local user has no level")
check(access.ldap_role(cfg, "Dana", lambda g: False, False)[0] == "owner", "directory user entry, even outside the allowed group")
check(access.ldap_role(cfg, "eve", lambda g: "NS-Read" in g, False)[0] == "read", "directory group entry")
check(access.ldap_role(cfg, "eve", lambda g: False, True)[0] == "none", "default 'none': only listed users and groups get in")
cfg2 = dict(cfg, ldap_default_role="read")
check(access.ldap_role(cfg2, "eve", lambda g: False, True)[0] == "read" and access.ldap_role(cfg2, "eve", lambda g: False, False)[0] == "none",
      "default level only for users who pass the allowed group")
check(access.default_config(True)["ldap_default_role"] == "owner" and access.default_config(False)["ldap_default_role"] == "read",
      "upgrade: a dashboard already using LDAP keeps its directory users' full access")

# ------------------------------------------------------------------ the app
from fake_netscaler import FakeNitro, NSIP  # noqa: E402
import app  # noqa: E402

fake = FakeNitro(True)
app.NetScalerAPI = lambda ip, u, p, port=80, protocol="http": fake
nc = app.load_nodes_config()
nc["instances"][0]["primary"].update(ip=NSIP, username="nsapi", password="x", protocol="http", port=80)
app.save_nodes_config(nc)
app.auth_config.update(password_hash=app.hash_password("Owner-Pass-2026"), is_default_password=False, username="admin")
app.save_auth_config(app.auth_config)
app.app.config["TESTING"] = True


def client(user, pw, source="local"):
    c = app.app.test_client()
    r = c.post("/login", data={"username": user, "password": pw, "auth_source": source})
    return c, r.status_code == 302 and "/login" not in (r.headers.get("Location") or "")


owner, ok = client("admin", "Owner-Pass-2026")
check(ok, "built-in admin signs in")
r = owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "rita", "role": "read", "password": "Rita-Pass-2026"})
check(r.status_code == 200, "owner adds a read-only local user", r.get_json())
r = owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "wil", "role": "read", "password": "short"})
check(r.status_code == 400, "a short password is refused")
owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "wil", "role": "read", "password": "Wil-Pass-2026x"})
r = owner.post("/api/access", json={"action": "save", "type": "local_group", "name": "ops", "role": "write", "members": ["wil"]})
check(r.status_code == 200, "owner adds a local group with a member")
r = owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "admin", "role": "read", "password": "Whatever-2026"})
check(r.status_code == 400, "the built-in admin cannot be redefined")
r = owner.post("/api/access", json={"action": "save", "type": "ldap_group", "name": "CN=NS-Ops,OU=Groups,DC=corp,DC=example,DC=com", "role": "write"})
check(r.status_code == 200, "owner maps a directory group")
j = owner.get("/api/access").get_json()
check(all("password_hash" not in u for u in j["local_users"]) and j["builtin_admin"] == "admin", "GET /api/access never returns password hashes")
check(app._db_documents()["access"][1], "accounts are a settings document for the external database")

reader, ok = client("rita", "Rita-Pass-2026")
check(ok, "a local read-only user signs in")
check(reader.get("/api/security/checklist").status_code == 200, "read: sees the checklist")
check(reader.get("/api/posture/review").status_code == 200, "read: sees the review")
r = reader.post("/api/security/mark", json={"id": "waf", "state": "done"})
check(r.status_code == 403 and r.get_json()["code"] == "forbidden", "read: cannot mark", r.status_code)
check(reader.post("/api/unlock-user", json={"node": "primary", "username": "eve"}).status_code == 403, "read: cannot unlock")
check(reader.get("/api/settings").status_code == 403, "read: cannot open the settings")
check(reader.get("/api/access").status_code == 403, "read: cannot see the accounts")
check(reader.post("/api/posture/tls/scan", json={"key": "gateway:GW_VS"}).status_code == 403, "read: cannot run a TLS test")
page = reader.get("/").get_data(as_text=True)
check('class="p-4 md:p-8 role-read"' in page and '"role": "read"' in page, "the page knows the level (controls hidden for read)")

writer, ok = client("wil", "Wil-Pass-2026x")
check(ok, "a user whose group gives write signs in")
check(writer.post("/api/security/mark", json={"id": "waf", "state": "done"}).status_code == 200, "write (through the group): can mark")
check(writer.get("/api/settings").status_code == 403, "write: cannot open the settings")
r = writer.post("/api/appliance/dns", json={"servers": ["192.0.2.53"]})
check(r.status_code == 403, "write: cannot set DNS")

owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "rita", "role": "owner"})
check(reader.get("/api/settings").status_code == 200, "a level raised takes effect at once (no new sign-in)")
owner.post("/api/access", json={"action": "delete", "type": "local_user", "name": "rita"})
check(reader.get("/api/security/checklist").status_code == 401, "a removed account is signed out")

# own account: an owner cannot remove or lower themselves
owner.post("/api/access", json={"action": "save", "type": "local_user", "name": "olga", "role": "owner", "password": "Olga-Pass-2026"})
olga, ok = client("olga", "Olga-Pass-2026")
r = olga.post("/api/access", json={"action": "save", "type": "local_user", "name": "olga", "role": "read"})
check(r.status_code == 400, "an owner cannot lower their own level")

# password change of a local account
r = olga.post("/change-password", data={"current_password": "Olga-Pass-2026", "new_password": "Olga-Pass-2027", "confirm_password": "Olga-Pass-2027"})
_, ok = client("olga", "Olga-Pass-2027")
check(ok, "a local user changes their own password")
_, ok = client("olga", "Olga-Pass-2026")
check(not ok, "the old password no longer works")

# LDAP sign-in gives the session the level found
app.ldap_enabled = lambda: True
app.ldap_sign_in = lambda u, p: ("write", "group CN=NS-Ops") if p == "dir-pass" else None
dirc, ok = client("dana", "dir-pass", "ldap")
check(ok and dirc.post("/api/security/mark", json={"id": "waf", "state": ""}).status_code == 200
      and dirc.get("/api/settings").status_code == 403, "directory user signs in with the level of their group")

# ------------------------------------------------------------------ DNS
r = owner.post("/api/appliance/dns", json={"servers": ["192.0.2.53"]})
check(r.status_code == 400, "outside the appliance DNS cannot be set here")
os.environ["NS_APPLIANCE"] = "1"
r = owner.post("/api/appliance/dns", json={"servers": ["192.0.2.53", "not-an-ip"]})
check(r.status_code == 400 and "not-an-ip" in r.get_json()["error"], "a DNS server that is not an address is refused")
r = owner.post("/api/appliance/dns", json={"servers": ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]})
check(r.status_code == 400, "at most three DNS servers")
r = owner.post("/api/appliance/dns", json={"servers": ["192.0.2.53", " 2001:db8::53 ", "192.0.2.53"]})
net = os.path.join(app.DATA_DIR, "network")
want = json.load(open(os.path.join(net, "dns.json")))
check(r.status_code == 200 and want["servers"] == ["192.0.2.53", "2001:db8::53"] and os.path.exists(os.path.join(net, "request")),
      "DNS servers written for the host agent, duplicates dropped", want)
j = owner.get("/api/appliance/dns").get_json()
check(j["configured"] == ["192.0.2.53", "2001:db8::53"] and j["pending"] is True, "GET shows what was set, pending until the agent runs")
del os.environ["NS_APPLIANCE"]

# ------------------------------------------------------------------ external address of a virtual server
r = owner.post("/api/posture/mark", json={"external": "gateway:GW_VS", "ip": "203.0.113.10", "host": "gw.example.com"})
check(r.status_code == 200, "external address saved")
r = owner.post("/api/posture/mark", json={"external": "gateway:GW_VS", "ip": "gw.example.com"})
check(r.status_code == 400, "a name instead of an address is refused")
t = next(x for x in owner.get("/api/posture/tls/targets").get_json()["targets"] if x["key"] == "gateway:GW_VS")
check(t["external"] == {"ip": "203.0.113.10", "host": "gw.example.com"}, "the target carries its external address")
import datetime  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

k = ec.generate_private_key(ec.SECP256R1())
nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gw.example.com")])
now = datetime.datetime.now(datetime.timezone.utc)
crt = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key()).serial_number(7)
       .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=90)).sign(k, hashes.SHA256()))
cd = tempfile.mkdtemp()
open(cd + "/c.pem", "wb").write(crt.public_bytes(serialization.Encoding.PEM))
open(cd + "/k.pem", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain(cd + "/c.pem", cd + "/k.pem")
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(50)
port = srv.getsockname()[1]


def serve():
    while True:
        try:
            cl, _ = srv.accept()
        except OSError:
            return

        def one(cl=cl):
            try:
                with sctx.wrap_socket(cl, server_side=True) as t:
                    t.settimeout(2)
                    if t.recv(2048).startswith(b"GET"):
                        t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
        threading.Thread(target=one, daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
real = app.posture_ns.scan_targets
app.posture_ns.scan_targets = lambda data: [dict(x, port=port) if x["name"] == "GW_VS" else x for x in real(data)]
owner.post("/api/posture/mark", json={"external": "gateway:GW_VS", "ip": "127.0.0.1", "host": "gw.example.com"})
r = owner.post("/api/posture/tls/scan", json={"key": "gateway:GW_VS", "connect": "external"})
jid = r.get_json().get("job")
for _ in range(60):
    st = owner.get(f"/api/posture/tls/job/{jid}").get_json()
    if st["state"] != "running":
        break
    time.sleep(0.3)
res = owner.get("/api/posture/tls/result?key=gateway:GW_VS").get_json()
check(res["target"]["connect"] == "external" and res["target"]["ip"] == "127.0.0.1" and res["target"]["sni"] == "gw.example.com"
      and res["target"]["vip"] == "192.0.2.80", "the test connects to the external address with its host name as SNI", res.get("target"))
srv.close()

print("\n" + ("all passed" if not bad else f"{bad} FAILED"))
sys.exit(1 if bad else 0)
