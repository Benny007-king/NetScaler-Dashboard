"""Roles (helpdesk / system / security / CISO), local and directory accounts, the
DNS setting, the external address of a virtual server, Citrix Director and the
helpdesk's user card.

    python tests/test_access.py
"""
import datetime
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.update(DATA_DIR=tempfile.mkdtemp(), APP_SSL="0", SYSLOG_PORT="0", SECURITY_POLL_SECS="0", HA_POLL_SECS="0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import access  # noqa: E402
import epa  # noqa: E402

bad = 0


def check(cond, what, extra=None):
    global bad
    print(("ok   " if cond else "FAIL ") + what + ("" if cond or extra is None else f"  -> {extra}"))
    bad += not cond


# ------------------------------------------------------------------ the rules
cfg = access.clean({"local_users": [{"username": "rita", "password_hash": "x", "roles": ["helpdesk"]},
                                    {"username": "RITA", "password_hash": "y", "roles": ["system"]},
                                    {"username": "bad name;", "password_hash": "x", "roles": ["helpdesk"]},
                                    {"username": "old", "password_hash": "x", "role": "owner"}],
                    "local_groups": [{"name": "sec", "roles": ["security"], "members": ["rita", "ghost"]}],
                    "ldap_users": [{"username": "dana", "roles": ["ciso"]}],
                    "ldap_groups": [{"group": "CN=Helpdesk,OU=Groups,DC=corp,DC=example,DC=com", "roles": ["helpdesk"]},
                                    {"group": "bad)(group", "roles": ["system"]}],
                    "ldap_default_role": "none"})
check([u["username"] for u in cfg["local_users"]] == ["rita", "old"], "clean: duplicates (any case) and bad names dropped")
check(cfg["local_users"][1]["roles"] == list(access.ROLES), "1.29.0 level 'owner' becomes every role")
check(cfg["ldap_default_roles"] == [], "1.29.0 default 'none' becomes no roles")
check(access.local_roles(cfg, "RITA") == ["helpdesk", "security"], "a local user gets its own and its groups' roles")
check(access.ldap_roles(cfg, "eve", lambda g: "Helpdesk" in g, False)[0] == ["helpdesk"], "directory group, even outside the allowed group")
check(access.ldap_roles(cfg, "eve", lambda g: False, True)[0] == [], "no default roles: only listed users and groups get in")
c = access.caps(["helpdesk"])
check(c["tabs"] == {"sessions", "unlock"} and c["actions"] == {"unlock"}, "helpdesk: Sessions and Unlock User")
c = access.caps(["system"])
check(c["tabs"] == {"wall", "overview", "applications", "failover", "security", "certificates"}
      and c["views"] == {"policies", "settings", "platform"} and "settings" in c["actions"], "system team: its tabs, the checklist, the settings")
c = access.caps(["security"])
check(c["tabs"] == {"sessions", "security"} and c["views"] == set(access.VIEWS) and "settings" not in c["actions"], "security team: Sessions and all of Security")
c = access.caps(["ciso"])
check(c["tabs"] == {"security"} and c["views"] == {"review"}, "CISO: the security review only")
check(access.api_need("/api/database/test", "POST") == ("action", "settings") and access.api_need("/api/whatever", "GET") == ("action", "settings"),
      "an API not in the table needs the settings role")

# ------------------------------------------------------------------ EPA in words
r = epa.explain('sys.client_expr("app_0_WIN-ANTIVIR_RTP_==_TRUE") && CLIENT.SYSTEM.DOMAIN.CONTAINS("corp") && CLIENT.OS(win10)')
check("an antivirus program" in r and any("domain" in x for x in r) and any("operating system" in x for x in r), "EPA expression in plain words", r)

# ------------------------------------------------------------------ the app
from fake_netscaler import FakeNitro, NSIP, stamp  # noqa: E402
import app  # noqa: E402
import security  # noqa: E402

fake = FakeNitro(True)
fake.unlock_user = lambda u: {"errorcode": 0, "message": "Done"}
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


admin, ok = client("admin", "Owner-Pass-2026")
check(ok, "built-in admin signs in")
page = admin.get("/").get_data(as_text=True)
check("Administrator" in page and '· <a href="/change-password"' not in page, "admin: no password link in the header")
for name, roles in (("hd", ["helpdesk"]), ("sys", ["system"]), ("sec", ["security"]), ("ciso", ["ciso"])):
    r = admin.post("/api/access", json={"action": "save", "type": "local_user", "name": name, "roles": roles, "password": f"{name}-Pass-2026!"})
    check(r.status_code == 200, f"admin adds a local {roles[0]} user", r.get_json())
r = admin.post("/api/access", json={"action": "save", "type": "local_user", "name": "x", "roles": [], "password": "Whatever-2026"})
check(r.status_code == 400, "an account needs at least one role")
r = admin.post("/api/access", json={"action": "save", "type": "ldap_group", "name": "CN=Helpdesk,OU=Groups,DC=corp,DC=example,DC=com", "roles": ["helpdesk"]})
check(r.status_code == 200, "admin maps a directory group to a role")
j = admin.get("/api/access").get_json()
check(all("password_hash" not in u for u in j["local_users"]) and [x["id"] for x in j["roles"]] == list(access.ROLES),
      "GET /api/access: no hashes; the roles described")

hd, _ = client("hd", "hd-Pass-2026!")
sysc, _ = client("sys", "sys-Pass-2026!")
sec, _ = client("sec", "sec-Pass-2026!")
ciso, _ = client("ciso", "ciso-Pass-2026!")
st = lambda c, url, **kw: (c.post(url, **kw) if "json" in kw else c.get(url)).status_code
check(st(hd, "/api/user-sessions") == 200 and st(hd, "/api/instances") == 200, "helpdesk: sessions and the instance list")
check(st(hd, "/api/security/checklist") == 403 and st(hd, "/api/lb-vservers") == 403 and st(hd, "/api/settings") == 403
      and st(hd, "/api/failover-history") == 403, "helpdesk: nothing else")
check(st(hd, "/api/unlock-user", json={"node": "primary", "username": "eve"}) != 403, "helpdesk: can unlock")
check(st(sysc, "/api/lb-vservers") == 200 and st(sysc, "/api/failover-history") == 200 and st(sysc, "/api/certificates") == 200
      and st(sysc, "/api/settings") == 200 and st(sysc, "/api/security/checklist") == 200, "system team: its tabs, the checklist and the settings")
check(st(sysc, "/api/user-sessions") == 403 and st(sysc, "/api/security/activity") == 403 and st(sysc, "/api/posture/review") == 403
      and st(sysc, "/api/unlock-user", json={"node": "primary", "username": "eve"}) == 403, "system team: no sessions, activity, review or unlock")
check(st(sysc, "/api/security/mark", json={"id": "waf", "state": "done"}) == 200, "system team: marks checklist items")
check(st(sec, "/api/user-sessions") == 200 and st(sec, "/api/security/activity") == 200 and st(sec, "/api/posture/review") == 200
      and st(sec, "/api/posture/tls/targets") == 200, "security team: sessions and all of Security")
check(st(sec, "/api/settings") == 403 and st(sec, "/api/lb-vservers") == 403, "security team: no settings, no applications")
check(st(ciso, "/api/posture/review") == 200 and st(ciso, "/api/security/checklist") == 403 and st(ciso, "/api/posture/tls/targets") == 403
      and st(ciso, "/api/user-sessions") == 403, "CISO: the review and nothing else")
check(st(ciso, "/api/posture/mark", json={"external": "gateway:GW_VS", "ip": "203.0.113.9"}) == 403, "CISO: no TLS-test marks")
page = hd.get("/").get_data(as_text=True)
check('<body class="p-4 md:p-8 can-unlock">' in page and '"tabs": ["sessions", "unlock"]' in page, "the page knows the helpdesk's tabs and actions")

admin.post("/api/access", json={"action": "save", "type": "local_user", "name": "hd", "roles": ["helpdesk", "ciso"]})
check(st(hd, "/api/posture/review") == 200, "a role added takes effect at once (no new sign-in)")
admin.post("/api/access", json={"action": "delete", "type": "local_user", "name": "hd"})
check(st(hd, "/api/user-sessions") == 401, "a removed account is signed out")
r = sysc.post("/api/access", json={"action": "save", "type": "local_user", "name": "sys", "roles": ["helpdesk"]})
check(r.status_code == 400, "a system-team user cannot take the settings role from themselves")

# password change of a local account
sysc.post("/change-password", data={"current_password": "sys-Pass-2026!", "new_password": "sys-Pass-2027!", "confirm_password": "sys-Pass-2027!"})
_, ok = client("sys", "sys-Pass-2027!")
check(ok, "a local user changes their own password")

# LDAP sign-in gets the roles found
app.ldap_enabled = lambda: True
real_sign_in = app.ldap_sign_in
app.ldap_sign_in = lambda u, p: (["security"], "group CN=Sec") if p == "dir-pass" else None
dirc, ok = client("dana", "dir-pass", "ldap")
check(ok and st(dirc, "/api/security/activity") == 200 and st(dirc, "/api/settings") == 403, "directory user signs in with the roles of their group")
app.ldap_sign_in = real_sign_in
app.ldap_enabled = lambda: False

# ------------------------------------------------------------------ DNS (settings)
os.environ["NS_APPLIANCE"] = "1"
check(st(sec, "/api/appliance/dns", json={"servers": ["192.0.2.53"]}) == 403, "DNS needs the settings role")
r = admin.post("/api/appliance/dns", json={"servers": ["192.0.2.53", " 2001:db8::53 ", "192.0.2.53"]})
want = json.load(open(os.path.join(app.DATA_DIR, "network", "dns.json")))
check(r.status_code == 200 and want["servers"] == ["192.0.2.53", "2001:db8::53"], "DNS servers written for the host agent", want)
check(st(sec, "/api/appliance/dns/lookup", json={"name": "localhost"}) == 403, "a name lookup needs the settings role")
r = admin.post("/api/appliance/dns/lookup", json={"name": "localhost"}).get_json()
check(r["addresses"] and not r["error"] and "servers" in r, "a name looked up as the dashboard does", r)
r = admin.post("/api/appliance/dns/lookup", json={"name": "not a name; rm -rf"}).get_json()
check(r["error"] == "Not a host name." and not r["addresses"], "anything but a host name is refused", r)
del os.environ["NS_APPLIANCE"]

# ------------------------------------------------------------------ a fake Director (Monitor Service OData)
NOW = datetime.datetime.now(datetime.timezone.utc)
iso = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
SKEY = "7f0c2b9e-1111-4222-8333-944455556666"
ODATA = {
    "Users": [{"Id": 42, "UserName": "CORP\\dana", "Upn": "dana@corp.example.com", "FullName": "Dana Example"}],
    "Sessions": [{"SessionKey": SKEY, "UserId": 42, "MachineId": "0a1b2c3d-4444-4555-8666-777788889999", "ConnectionState": 5, "SessionType": 0, "CurrentConnectionId": 9,
                  "StartDate": iso(NOW - datetime.timedelta(hours=1)), "EndDate": None}],
    "Connections": [{"Id": 9, "SessionKey": SKEY, "ClientName": "DANA-LAPTOP", "ClientAddress": "192.168.1.23",
                     "ClientVersion": "19.12.0.1", "ClientPlatform": "Windows",
                     "LogOnStartDate": iso(NOW - datetime.timedelta(minutes=61)), "BrokeringDate": iso(NOW - datetime.timedelta(minutes=61) + datetime.timedelta(seconds=3)),
                     "ProfileLoadStartDate": iso(NOW - datetime.timedelta(minutes=60)), "ProfileLoadEndDate": iso(NOW - datetime.timedelta(minutes=60) + datetime.timedelta(seconds=70))}],
    "Machines": [{"Id": "0a1b2c3d-4444-4555-8666-777788889999", "Name": "CORP\\VDA-07", "DnsName": "vda-07.corp.example.com", "IPAddress": "192.0.2.150",
                  "CurrentRegistrationState": 1, "CurrentPowerState": 3, "IsInMaintenanceMode": False, "FaultState": 1}],
    "SessionMetrics": [{"SessionId": SKEY, "CollectedDate": iso(NOW - datetime.timedelta(minutes=i)), "IcaRttMS": 260,
                        "WanLatency": 210, "DcLatency": 4} for i in range(5)],
    "ConnectionFailureLogs": [{"UserId": 42, "FailureDate": iso(NOW - datetime.timedelta(hours=2)), "ConnectionFailureEnumValue": 28}],
}
seen = []


class OData(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        seen.append(self.path)
        if not self.headers.get("Authorization"):
            self.send_response(401); self.send_header("WWW-Authenticate", "NTLM"); self.send_header("Content-Length", "0"); self.end_headers(); return
        ent = self.path.split("/Data/")[-1].split("?")[0]
        body = json.dumps({"value": ODATA.get(ent, [])}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)


od = ThreadingHTTPServer(("127.0.0.1", 0), OData)
threading.Thread(target=od.serve_forever, daemon=True).start()
import director  # noqa: E402


class FakeAuth:   # stands in for NTLM: the fake server only wants an Authorization header
    def __init__(self, *a): pass

    def __call__(self, r):
        r.headers["Authorization"] = "NTLM test"
        return r


import requests_ntlm  # noqa: E402
requests_ntlm.HttpNtlmAuth = FakeAuth
dcfg = {"enabled": True, "mode": "onprem", "url": f"http://127.0.0.1:{od.server_address[1]}/Citrix/Monitor/OData/v4/Data",
        "username": "CORP\\svc", "password": "x"}
check(st(sec, "/api/director", json=dcfg) == 403, "Director settings need the settings role")
r = admin.post("/api/director/test", json=dcfg)
check(r.get_json()["success"] is True, "Director test connection", r.get_json())
admin.post("/api/director", json=dcfg)
check(admin.get("/api/director").get_json().get("password_set") is True and "password" not in admin.get("/api/director").get_json(),
      "Director password stored, never sent back")
check(app._db_documents()["director"][1], "Director settings are a document for the external database")

# ------------------------------------------------------------------ the helpdesk card
admin.post("/api/access", json={"action": "save", "type": "local_user", "name": "hd2", "roles": ["helpdesk"], "password": "hd2-Pass-2026!"})
hd2, _ = client("hd2", "hd2-Pass-2026!")
iid = str(app.get_instance(None)["id"])
t = time.time()
line = (f'{stamp(t - 120)} ns-gw01 0-PPE-0 : default SSLVPN CLISEC_CHECK 900 0 : User dana - Client_ip 198.51.100.7 - '
        f'Vserver 192.0.2.80:443 - Client_security_expression "CLIENT.APPLICATION.AV(any).VERSION==LATEST && CLIENT.APPLICATION.FW(any) EXISTS" - Status "Failed"')
ev = security.parse_line(line)
ev.update(instance=iid, node="primary")
app.db.add_security_events([{"instance": iid, "node": "primary", "ts_epoch": ev["ts"], "kind": ev["kind"], "etype": ev["etype"],
                             "client_ip": ev["client_ip"], "url": "", "profile": "", "action": ev["action"], "username": ev["username"],
                             "session": "", "message": ev["message"], "detail": json.dumps(ev["fields"]), "raw": line, "ev_key": "t1"}])
r = hd2.get("/api/troubleshoot/user?user=dana&ping=0")
j = r.get_json()
check(r.status_code == 200 and j["director"] is True, "helpdesk card built with Director", j.get("director_error"))
chk = {c["id"]: c for c in j.get("checks", [])}
check(chk.get("epa", {}).get("status") == "bad" and "an antivirus program" in chk["epa"]["detail"]["missing"],
      "device check failed - and what the computer lacks", chk.get("epa"))
check(chk.get("gateway", {}).get("status") == "ok", "Gateway session found on the NetScaler", chk.get("gateway"))
check(chk.get("logon", {}).get("status") in ("warn", "bad") and "Profile load" in chk["logon"]["summary"], "slow logon: the profile load named", chk.get("logon"))
check(chk.get("client", {}).get("status") == "warn" and "19.12" in chk["client"]["summary"], "old Workspace app flagged", chk.get("client"))
check(chk.get("launch", {}).get("status") in ("warn", "bad") and "network" in chk["launch"]["summary"].lower(), "a failed launch explained", chk.get("launch"))
check(chk.get("network", {}).get("status") == "warn" and j["network"]["where"] in ("internet", "home"), "network: the delay is on the user's side", j.get("network"))
check(j["next_steps"] and any("antivirus" in x for x in j["next_steps"]), "what to tell the user", j.get("next_steps"))
check(st(ciso, "/api/troubleshoot/user?user=dana&ping=0") == 403, "the card is for roles with the Sessions tab")
check(any("SessionMetrics" in p and "filter" in p for p in seen) and any("Users" in p and "tolower" in p for p in seen),
      "Director is asked with OData filters", seen[:6])

# ------------------------------------------------------------------ external address of a virtual server
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

k = ec.generate_private_key(ec.SECP256R1())
nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gw.example.com")])
crt = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key()).serial_number(7)
       .not_valid_before(NOW - datetime.timedelta(days=1)).not_valid_after(NOW + datetime.timedelta(days=90)).sign(k, hashes.SHA256()))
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
                with sctx.wrap_socket(cl, server_side=True) as tt:
                    tt.settimeout(2)
                    if tt.recv(2048).startswith(b"GET"):
                        tt.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
        threading.Thread(target=one, daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
real = app.posture_ns.scan_targets
app.posture_ns.scan_targets = lambda data: [dict(x, port=port) if x["name"] == "GW_VS" else x for x in real(data)]
check(st(sec, "/api/posture/mark", json={"external": "gateway:GW_VS", "ip": "127.0.0.1", "host": "gw.example.com"}) == 200,
      "security team saves an external address")
r = sec.post("/api/posture/tls/scan", json={"key": "gateway:GW_VS", "connect": "external"})
jid = r.get_json().get("job")
for _ in range(60):
    s_ = sec.get(f"/api/posture/tls/job/{jid}").get_json()
    if s_["state"] != "running":
        break
    time.sleep(0.3)
res = sec.get("/api/posture/tls/result?key=gateway:GW_VS").get_json()
check(res["target"]["connect"] == "external" and res["target"]["ip"] == "127.0.0.1" and res["target"]["sni"] == "gw.example.com",
      "the test connects to the external address with its host name as SNI", res.get("target"))
srv.close()

print("\n" + ("all passed" if not bad else f"{bad} FAILED"))
sys.exit(1 if bad else 0)
