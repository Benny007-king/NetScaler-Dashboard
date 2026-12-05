"""Device check (EPA) failures from the Gateway log, and the Gateway session lines
that must never be taken for them.

    python tests/test_epa.py
"""
import json
import os
import sys
import tempfile
import time

os.environ.update(DATA_DIR=tempfile.mkdtemp(), APP_SSL="0", SYSLOG_PORT="0", SECURITY_POLL_SECS="0", HA_POLL_SECS="0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import epa  # noqa: E402
import security  # noqa: E402
from fake_netscaler import FakeNitro, NSIP, GW_IP, stamp  # noqa: E402

bad = 0


def check(cond, what, extra=None):
    global bad
    print(("ok   " if cond else "FAIL ") + what + ("" if cond or extra is None else f"  -> {extra}"))
    bad += not cond


t = time.time()
# The lines as the Gateway writes them with "set vpn parameter -clientSecurityLog ON"
SCAN = (f'{stamp(t - 600)} Error 0-PPE-0 : default SSLVPN CLISEC_EXP_EVAL 107 0 :  CaseID 38136: - Client IP 198.51.100.44 - '
        f'Vserver {GW_IP}:443 - Client security check CLIENT.APPLICATION.AV(any).VERSION==LATEST FAILED(3) on the client machine')
SCAN2 = (f'{stamp(t - 600)} Error 0-PPE-0 : default SSLVPN CLISEC_EXP_EVAL 108 0 :  CaseID 38136: - Client IP 198.51.100.44 - '
         f'Vserver {GW_IP}:443 - Client security check CLIENT.FILE(\\"C:\\\\corp\\\\device.id\\") EXISTS FAILED(3) on the client machine')
OUTCOME = (f'{stamp(t - 600)} Error 0-PPE-0 : default SSLVPN CLISEC_CHECK 109 0 :  CaseID: 38136 - Client IP 198.51.100.44 - '
           f'Vserver {GW_IP}:443 - Client_security_expression "CLIENT.APPLICATION.AV(any).VERSION==LATEST && CLIENT.FILE(\\"C:\\\\corp\\\\device.id\\") EXISTS" - '
           f'Client_security_check "Failed - User not allowed to login"')
PASSED = (f'{stamp(t - 600)} ns-gw01 0-PPE-0 : default SSLVPN CLISEC_EXP_EVAL 110 0 :  CaseID 38137: - Client IP 198.51.100.44 - '
          f'Vserver {GW_IP}:443 - Client security check CLIENT.OS(win10) EXISTS PASSED on the client machine')
NFACTOR = f'{stamp(t - 500)} ns-gw01 0-PPE-0 : default AAA Message 2018 0 : "ns_aaa_nfactor_epa_eval: Evaluation to deny, Reason:2, Sending logs to ADM if configured"'
ALONE = (f'{stamp(t - 400)} Error 0-PPE-0 : default SSLVPN CLISEC_CHECK 111 0 :  CaseID: 55555 - Client IP 203.0.113.77 - '
         f'Vserver {GW_IP}:443 - Client_security_expression "CLIENT.OS(win10) EXISTS" - Client_security_check "Failed - User not allowed to login"')
# lior signed in from the same address earlier today
LIOR = (f'{stamp(t - 1500)} ns-gw01 0-PPE-0 : default SSLVPN LOGIN 6100 0 : Context lior@198.51.100.44 - SessionId: 77 - User lior - '
        f'Client_ip 198.51.100.44 - Nat_ip "Mapped Ip" - Vserver {GW_IP}:443 - Browser_type "Mozilla/5.0" - SSLVPN_client_type CVPN - Group(s) "N/A"')
# a session line whose groups mention EPA and a failure: a session, never an EPA event
KIM = (f'{stamp(t - 900)} ns-gw01 0-PPE-1 : default SSLVPN LOGIN 6200 0 : Context kim@198.51.100.60 - SessionId: 88 - User kim - '
       f'Client_ip 198.51.100.60 - Nat_ip "Mapped Ip" - Vserver {GW_IP}:443 - Browser_type "CitrixReceiver/24.2 Windows" - '
       f'SSLVPN_client_type ICA - Group(s) "EPA-Failed,Quarantine,VPN-Users"')
KIM_UA = (f'{stamp(t - 905)} ns-gw01 0-PPE-1 : default RESPONDER Message 6199 0 :  "ICA Gateway Login SUCCESS | Client IP: 198.51.100.60 | '
          f'User: kim | Session ID: 9b1c | OS: Windows 10/11 | Access Type: Client - Citrix Workspace App | Gateway FQDN: gw.example.com | '
          f'User-Agent: CitrixReceiver/24.2 Windows | Timestamp: x | Note: y"')
KIM_OUT = (f'{stamp(t - 300)} ns-gw01 0-PPE-1 : default SSLVPN LOGOUT 6250 0 : Context kim@198.51.100.60 - SessionId: 88 - User kim - '
           f'Client_ip 198.51.100.60 - Vserver {GW_IP}:443 - Start_time "{stamp(t - 900)}" - End_time "{stamp(t - 300)}" - '
           f'Total_policies_denied 0 - LogoutMethod "Explicit" - Group(s) "EPA-Failed,Quarantine,VPN-Users"')

# ------------------------------------------------------------------ parsing
for name, line in (("LOGIN", KIM), ("LOGOUT", KIM_OUT)):
    ev = security.parse_line(line)
    check(ev and ev["kind"] == ("vpn_login" if name == "LOGIN" else "vpn_logout"),
          f"a {name} line with an 'EPA-Failed' / 'Quarantine' group stays a session line", ev and ev["kind"])
ev = security.parse_line(SCAN)
f = ev["fields"]
check(ev["kind"] == "epa_fail" and f["case_id"] == "38136" and ev["client_ip"] == "198.51.100.44"
      and f["expression"] == "CLIENT.APPLICATION.AV(any).VERSION==LATEST" and f["result"].startswith("FAILED(3)")
      and f["result_code"] == "3", "CLISEC_EXP_EVAL: the case ID, the address, the failed check and its result, exactly", f)
check("an antivirus program" in f.get("requires", ""), "the failed check in plain words", f.get("requires"))
ev = security.parse_line(OUTCOME)
check(ev["kind"] == "epa_fail" and ev["username"] == "" and ev["message"] == "Failed - User not allowed to login",
      "CLISEC_CHECK: the Gateway's verdict; 'User not allowed' is not a user name", (ev["username"], ev["message"]))
check(security.parse_line(PASSED) is None, "a passed scan is not an event")
ev = security.parse_line(NFACTOR)
check(ev["kind"] == "epa_fail" and ev["fields"].get("result_code") == "2", "nFactor EPA deny with its reason code", ev["fields"])

# ------------------------------------------------------------------ the app
import app  # noqa: E402

fake = FakeNitro(True)
app.NetScalerAPI = lambda ip, u, p, port=80, protocol="http": fake
nc = app.load_nodes_config()
nc["instances"][0]["primary"].update(ip=NSIP, username="nsapi", password="x", protocol="http", port=80)
app.save_nodes_config(nc)
app.auth_config.update(password_hash=app.hash_password("Owner-Pass-2026"), is_default_password=False, username="admin")
app.save_auth_config(app.auth_config)
app.app.config["TESTING"] = True
iid = str(app.get_instance(None)["id"])


def store(line, key, kind=None):
    ev = security.parse_line(line)
    row = security.make_row(ev, iid, "primary")
    row["ev_key"] = key
    if kind:                                   # how 1.30.0 stored it
        row["kind"] = kind
    app.db.add_security_events([row])


# 1.30.0 took kim's LOGIN / LOGOUT lines for EPA failures
store(KIM, "kim1", kind="epa_fail")
store(KIM_OUT, "kim2", kind="epa_fail")
store(KIM_UA, "kim0")
for i, line in enumerate((SCAN, SCAN2, OUTCOME, NFACTOR, ALONE, LIOR)):
    store(line, f"e{i}")
# noa's session is known only from NITRO; she signed in three hours ago with Chrome
store(f'{stamp(t - 3 * 3600)} ns-gw01 0-PPE-0 : default RESPONDER Message 6300 0 :  "ICA Gateway Login SUCCESS | Client IP: 198.51.100.12 | '
      f'User: noa | Session ID: 5d2e | OS: macOS | Access Type: Browser - Chrome | Gateway FQDN: gw.example.com | '
      f'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0 | Timestamp: x | Note: y"', "noa0")
n = app.db.reclassify_security("epa_fail", security.reparse_stored)
check(n == 2, "stored lines read again: kim's LOGIN and LOGOUT are session lines once more", n)
check(app.db.reclassify_security("epa_fail", security.reparse_stored) == 0, "reading them again changes nothing")

c = app.app.test_client()
c.post("/login", data={"username": "admin", "password": "Owner-Pass-2026", "auth_source": "local"})
rows = c.get("/api/user-sessions").get_json()["sessions"]
kim = [r for r in rows if r["user"] == "kim"]
check(kim and kim[0]["type"] == "Workspace app (ICA proxy)" and kim[0]["status"] == "Terminated",
      "kim's session is back, with its connection type", kim and {k: kim[0][k] for k in ("type", "status")})
d = kim[0]["detail"] if kim else {}
check(d.get("client_os") == "Windows 10/11" and d.get("user_agent") == "CitrixReceiver/24.2 Windows"
      and d.get("access_type") == "Client - Citrix Workspace App", "... and its OS, user agent and access type", d)
noa = [r for r in rows if r["user"] == "noa" and r["status"] == "Active"]
nd = noa[0]["detail"] if noa else {}
check(nd.get("client_os") == "macOS" and nd.get("access_type") == "Browser - Chrome" and "Chrome" in nd.get("user_agent", ""),
      "a session known only from NITRO still gets the OS, access type and user agent of its sign-in hours earlier", nd)
epa_rows = [r for r in rows if r["type"] == "Device check (EPA)"]
lior = [r for r in epa_rows if r["user"] == "lior"]
check(len(lior) == 1 and lior[0]["status"] == "Failed" and lior[0]["detail"]["epa_case_id"] == "38136",
      "the failed device check is one row (one case ID), named by the address lior signed in from", [(r["user"], r["detail"].get("epa_case_id")) for r in epa_rows])
ld = lior[0]["detail"] if lior else {}
checks = {x["check"]: x["result"] for x in ld.get("epa_checks", [])}
check(checks.get("CLIENT.APPLICATION.AV(any).VERSION==LATEST", "").startswith("FAILED(3)") and len(checks) == 2
      and ld.get("epa_outcome") == "Failed - User not allowed to login" and "note" in ld,
      "... with each failed check and its result as logged, and the Gateway's verdict", ld)
check(any(r["user"].startswith("—") and r["detail"].get("epa_case_id") == "55555" for r in epa_rows),
      "an attempt nobody signed in from is shown without a user")

r = c.get("/api/troubleshoot/user?user=lior&ping=0").get_json()
e = next((x for x in r["checks"] if x["id"] == "epa"), {})
check(e.get("status") in ("bad", "warn") and "38136" in e.get("summary", "") and "2 checks failed" in e.get("summary", "")
      and any(f["result"].startswith("FAILED(3)") for a in e["detail"]["attempts"] for f in a["failed"]),
      "the user card: the exact failed checks and the case ID", e.get("summary"))
check(any("antivirus" in m for m in e.get("detail", {}).get("missing", [])), "... and what the computer needs", e.get("detail"))
r = c.get("/api/troubleshoot/user?user=38136&ping=0").get_json()
check(r["user"] == "lior" and r.get("case_id") == "38136", "the case ID from the error page finds the user", (r.get("user"), r.get("case_id")))
r = c.get("/api/troubleshoot/user?user=55555&ping=0").get_json()
check(r.get("case_only") and any(x["id"] == "epa" and x["status"] == "bad" for x in r["checks"]),
      "a case ID with no user still shows what failed", r.get("checks"))
r = c.get("/api/troubleshoot/user?user=kim&ping=0").get_json()
g = next((x for x in r["checks"] if x["id"] == "gateway"), {})
check((g.get("detail") or {}).get("device", {}).get("os") == "Windows 10/11" and r["sessions"] and r["sessions"][0]["device"].get("user_agent"),
      "the user card shows the OS, the client and the user agent", (g, r.get("sessions")))
check(not any(x["id"] == "epa" and x["status"] == "bad" for x in r["checks"]), "kim's groups do not make a failed device check")

# ---------------------------------------------- post-authentication EPA (LDAP, then the check)
# After the sign-in the lines name the user: "User benny: -" on the scan, "User: benny -" on the verdict.
PA_SCAN = (f'{stamp(t - 200)} ns-gw01 0-PPE-0 : default SSLVPN CLISEC_EXP_EVAL 120 0 :  User benny: - ClientIP 198.51.100.80 - '
           f'Vserver {GW_IP}:443 - Client security check CLIENT.SYSTEM.DOMAIN(lab.local) EXISTS FAILED(3) on the client machine')
PA_OUT = (f'{stamp(t - 200)} ns-gw01 0-PPE-0 : default SSLVPN CLISEC_CHECK 121 0 :  User: benny - ClientIP 198.51.100.80 - '
          f'Vserver {GW_IP}:443 - Client_security_expression "CLIENT.SYSTEM.DOMAIN(lab.local) EXISTS" - '
          f'Client_security_check "Failed - User not allowed to login"')
check(security.parse_line(PA_SCAN)["username"] == "benny" and security.parse_line(PA_OUT)["username"] == "benny",
      "post-authentication lines: the user, without the colon the scan line puts after the name",
      (security.parse_line(PA_SCAN)["username"], security.parse_line(PA_OUT)["username"]))
ev = security.parse_line(PA_SCAN)
row = security.make_row(ev, iid, "primary")
row.update(ev_key="pa0", username="benny:")          # as 1.31 stored it
app.db.add_security_events([row])
store(PA_OUT, "pa1")
app.db.reclassify_security("epa_fail", security.reparse_stored)       # done at every start
check(not [e for e in app.db.get_security_events(instance=iid, since=t - 3600, kinds=("epa_fail",)) if e["username"] == "benny:"],
      "a user name stored with the colon is read again without it")
# 1.31 also took the verdict line for a failed sign-in of a user called "not"
app.db.upsert_sessions("primary", [app._synthetic_row("not", "Failed", when=app._fmt_ts(t - 600), conn_type="AAA login",
                                                       sid="not|Failed|x", extra={"log_line": OUTCOME, "source": "Appliance audit log"})],
                       instance=iid)
# the Gateway: a quarantine group for failed checks, client security logging off; its
# audit log holds the device-check lines
base_data = fake.data
fake.data = lambda: dict(base_data(), epaaction=[{"name": "EPA_Domain", "csecexpr": "sys_0_DOMAIN_SUFFIX_anyof_lab.local[COMMENT: Domain]",
                                                  "quarantinegroup": "Quarantine", "defaultepagroup": "EPA-OK"}],
                         vpnparameter={"sesstimeout": 30, "clientsecuritylog": "OFF"},
                         vpnsessionaction=[{"name": "SA_Classic", "clientsecurity": "CLIENT.OS(win10) EXISTS"}],
                         auditsyslogaction=[{"name": "Dashboard_Syslog_Action", "serverip": "192.0.2.99",
                                             "loglevel": ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL"]}],
                         auditmessages=[{"value": v} for v in (PA_SCAN, PA_OUT, OUTCOME)])
security.own_addresses = lambda: {"192.0.2.99"}
app._EPA_CFG.clear()
res = c.get("/api/user-sessions").get_json()
rows = res["sessions"]
check(not [r for r in rows if r["type"] == "AAA login" and r["user"] in ("not", "benny", "benny:")],
      "a device-check line is never a failed sign-in (no user 'not'), from the log or from the stored history",
      [(r["user"], r["type"]) for r in rows if r["type"] == "AAA login"])
ben = [r for r in rows if r["type"] == "Device check (EPA)" and r["user"] == "benny"]
bd = ben[0]["detail"] if ben else {}
check(len(ben) == 1 and bd.get("epa_outcome") == "Failed - User not allowed to login" and "note" not in bd
      and [x["check"] for x in bd.get("epa_checks", [])] == ["CLIENT.SYSTEM.DOMAIN(lab.local) EXISTS"],
      "benny's failed post-authentication check: one row, his name from the log, the check that failed", ben)
kim = [r for r in rows if r["user"] == "kim" and r["type"] != "Device check (EPA)"]
check(kim and "quarantine group Quarantine" in (kim[0]["detail"].get("epa_outcome") or ""),
      "a session in the EPA quarantine group says the device check failed", kim and kim[0]["detail"])
texts = " ".join(n["text"] for n in res.get("notices") or [])
check("clientSecurityLog ON" in texts and "syslog" in texts,
      "the Sessions tab says the Gateway does not log classic device checks, and that no syslog arrives", res.get("notices"))
check("-logLevel ALL" in texts and "Dashboard_Syslog_Action" in texts,
      "... and that nFactor device checks are written at DEBUG, which the syslog action here does not send", res.get("notices"))
r = c.get("/api/troubleshoot/user?user=benny&ping=0").get_json()
e = next((x for x in r["checks"] if x["id"] == "epa"), {})
check(e.get("status") == "bad" and "CLIENT.SYSTEM.DOMAIN" in json.dumps(e.get("detail")),
      "the user card finds benny's failed check by his name - he never signed in, so there is no address to go by", e)

# ------------------------------------------- nFactor EPA (an EPA factor after LDAP), NetScaler 14.1
# The lines as the user's Gateway wrote them (addresses and names replaced): generic
# "SSLVPN Message" lines, at DEBUG, with clientSecurityLog OFF; the Case ID is hex.
def nf(sec, seq, body):
    return f'Dec  5 08:12:54 ns-lx  {stamp(t - sec)} ns-gw01 0-PPE-0 : default SSLVPN Message {seq} 0 :  "{body}"'
NF_LOGIN = nf(103, 2183049, 'AAAD API: sending login req to aaad for <rina>, factor <LDAP_and_Post_EPA_Auth>, auth type 4129, trans id 892609')
NF_EVAL = nf(100, 2183054, '[Client IP:Port - 198.51.100.90:64324] - nFactor EPA:nFactor EPA: evaluating results, is epa_cancelled <0>, user: <rina>')
NF_CHECK = nf(100, 2183055, '[Client IP:Port - 198.51.100.90:64324] - User: rina - Client_security_expression "app_0_ANTIVIR_0_0_RTP_==_TRUE" -Client_security_check Fail')
NF_CODE = nf(100, 2183057, '[Client IP:Port - 198.51.100.90:64324] - epas result: 2 for [69bf640a:bb01]#012')
NF_RESULT = nf(99, 2183058, '[Client IP:Port - 198.51.100.90:64325] - Updating plugin result as pluginstate2pluginresultseyJlcGFFcnJvcnMiOiIiLCJlcGFNZXNzYWdlIjoiQ2FzZSBJRCA6IGE3Yzk1IiwidHlwZSI6IkZhaWxlZCJ9Cg== - {"epaErrors":"","epaMessage":"Case ID : a7c95","type":"Failed"}#012 in DHT')
ev = security.parse_line(NF_CHECK)
check(ev and ev["kind"] == "epa_fail" and ev["username"] == "rina" and ev["client_ip"] == "198.51.100.90"
      and ev["fields"].get("expression") == "app_0_ANTIVIR_0_0_RTP_==_TRUE" and ev["fields"].get("result") == "Fail",
      "nFactor: the failed check, its user and address from a 'Message' line", ev)
ev = security.parse_line(NF_RESULT)
check(ev and ev["session"] == "a7c95" and ev["fields"].get("result") == "Failed", "nFactor: the verdict and the hexadecimal Case ID", ev)
check(all(security.parse_line(x) is None for x in (NF_EVAL, NF_CODE)), "nFactor: the steps without a verdict are no events")
for i, line in enumerate((NF_LOGIN, NF_EVAL, NF_CHECK, NF_CODE, NF_RESULT)):
    ev = security.parse_line(line)
    if ev:
        row = security.make_row(ev, iid, "primary")
        row["ev_key"] = f"nf{i}"
        app.db.add_security_events([row])
rows = c.get("/api/user-sessions").get_json()["sessions"]
rina = [r for r in rows if r["type"] == "Device check (EPA)" and r["user"] == "rina"]
rd = rina[0]["detail"] if rina else {}
check(len(rina) == 1 and rd.get("epa_case_id") == "a7c95" and rd.get("epa_outcome") == "Failed"
      and [x["check"] for x in rd.get("epa_checks", [])] == ["app_0_ANTIVIR_0_0_RTP_==_TRUE"]
      and "real-time protection" in json.dumps(rd.get("epa_checks")),
      "the failed nFactor check is one row: rina, case a7c95, the check and what the computer needs", rina)
r = c.get("/api/troubleshoot/user?user=A7C95&ping=0").get_json()
check(r.get("user") == "rina" and r.get("case_id") == "a7c95", "the hexadecimal case ID from the error page finds rina", (r.get("user"), r.get("case_id")))
e = next((x for x in r["checks"] if x["id"] == "epa"), {})
check(e.get("status") == "bad" and "a7c95" in e.get("summary", ""), "... and her card shows the failed check", e.get("summary"))
# lines nobody recognises are kept (and shown on the Security tab); EPA steps are not among them
for line in (NF_LOGIN, NF_EVAL, NF_CODE):
    security.note_unrecognised(iid, line, "audit log")
security.note_unrecognised(iid, NF_LOGIN, "audit log")              # read again a minute later: once
act = c.get("/api/security/activity?range=1h").get_json()
unk = act["receiver"].get("unrecognised") or []
check(len(unk) == 1 and "AAAD API" in unk[0]["line"], "an unrecognised sign-in line is listed once; EPA steps are not", unk)

# a node given by host name: its syslog is still taken (it arrives from the name's address)
check(app._syslog_sender("127.0.0.1") is None, "a sender that is no node is refused")
nc = app.load_nodes_config()
nc["instances"][0]["primary"]["ip"] = "localhost"
app.save_nodes_config(nc)
check(app._syslog_sender("127.0.0.1") == iid, "a node configured by host name: its log is accepted from the address of the name",
      app._syslog_sender("127.0.0.1"))

print("\n" + ("all passed" if not bad else f"{bad} FAILED"))
sys.exit(1 if bad else 0)
