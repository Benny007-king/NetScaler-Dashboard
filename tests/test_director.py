"""Citrix Director's Monitor Service through OData v3 (WCF Data Services), as a
Controller that lists only OData v1-v3 serves it: verbose JSON, /Date(ms)/ dates,
typed guid'...' / datetime'...' literals in $filter, the address without /Data.

    python tests/test_director.py
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
import requests_ntlm  # noqa: E402

bad = 0


def check(cond, what, extra=None):
    global bad
    print(("ok   " if cond else "FAIL ") + what + ("" if cond or extra is None else f"  -> {extra}"))
    bad += not cond


class FakeAuth:   # stands in for NTLM
    def __init__(self, *a): pass

    def __call__(self, r):
        r.headers["Authorization"] = "NTLM test"
        return r


requests_ntlm.HttpNtlmAuth = FakeAuth
import director  # noqa: E402

now_ms = int(time.time() * 1000)
SKEY = "7f0c2b9e-1111-4222-8333-944455556666"
MID = "0a1b2c3d-4444-4555-8666-777788889999"
ODATA = {
    "Users": [{"__metadata": {"type": "User"}, "Id": 42, "UserName": "LAB\\dana", "Upn": "dana@lab.local", "FullName": "Dana"}],
    "Sessions": [{"SessionKey": SKEY, "UserId": 42, "MachineId": MID, "ConnectionState": 5, "SessionType": 0,
                  "CurrentConnectionId": 9, "StartDate": f"/Date({now_ms - 3600000})/", "EndDate": None}],
    "Connections": [{"Id": 9, "SessionKey": SKEY, "ClientVersion": "2409.10.0.5", "ClientPlatform": "Windows",
                     "ProfileLoadStartDate": f"/Date({now_ms - 3500000})/", "ProfileLoadEndDate": f"/Date({now_ms - 3459000})/"}],
    "Machines": [{"Id": MID, "Name": "LAB\\VDA-07", "CurrentRegistrationState": 1, "CurrentPowerState": 3, "FaultState": 1}],
    "SessionMetrics": [{"SessionId": SKEY, "CollectedDate": f"/Date({now_ms - 60000})/", "IcaRttMS": 90}],
    "ConnectionFailureLogs": [],
}
seen = []


class V3(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        seen.append((unquote(self.path.replace("+", " ")), self.headers.get("Accept", ""), self.headers.get("MaxDataServiceVersion", "")))
        if "/OData/v3/Data/" not in self.path:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        ent = self.path.split("/Data/")[-1].split("?")[0]
        rows = ODATA.get(ent, [])
        # page the users: the first answer carries __next
        if ent == "Users" and "skiptoken" not in self.path:
            body = {"d": {"results": [], "__next": self.path + "&$skiptoken=1"}}
        else:
            body = {"d": {"results": rows}}
        b = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json;odata=verbose")
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)


srv = ThreadingHTTPServer(("127.0.0.1", 0), V3)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}/Citrix/Monitor/OData/v3"      # as Get-MonitorServiceInstance prints it
d = director.Director({"mode": "onprem", "url": base, "username": "LAB\\svc", "password": "x"})
check(d.v3 and d.base.endswith("/OData/v3/Data"), "v3 address recognised, /Data added", d.base)
ok, msg = d.test()
check(ok, "test connection over v3", msg)
rep = d.user_report("dana")
check(rep.get("found") and rep["sessions"] and rep["sessions"][0]["state"] == "Active", "the user and the session found (paging through __next)", rep)
s0 = rep["sessions"][0] if rep.get("sessions") else {}
check((s0.get("machine") or {}).get("Name") == "LAB\\VDA-07" and s0.get("metrics"), "machine and latency samples read", s0)
check(str(s0.get("start", "")).endswith("Z") and "/Date(" not in json.dumps(rep), "/Date(ms)/ turned into ISO times", s0.get("start"))
steps = dict(director.logon_steps(s0.get("connection") or {}))
check(steps.get("Profile load") == 41.0, "logon steps from v3 dates", steps)
flt = " ".join(p for p, _, _ in seen)
check(f"MachineId" not in flt and f"Id eq guid'{MID}'" in flt and f"SessionId eq guid'{SKEY}'" in flt, "GUIDs written guid'...'", flt[-400:])
check("EndDate gt datetime'" in flt and "CollectedDate gt datetime'" in flt, "dates written datetime'...'")
check(all("odata=verbose" in a and v == "3.0" for _, a, v in seen), "v3 headers sent")
check("__metadata" not in json.dumps(rep), "OData metadata dropped")

bad404 = director.Director({"mode": "onprem", "url": base.replace("v3", "v4") + "/Data", "username": "x", "password": "x"})
ok, msg = bad404.test()
check(not ok and "Get-MonitorServiceInstance" in msg, "a 404 says where to find the right address", msg)
v4 = director.Director({"mode": "onprem", "url": "http://ddc/Citrix/Monitor/OData/v4/Data"})
check(not v4.v3 and v4.guid(SKEY) == SKEY and "datetime" not in v4.when(director.datetime.now(director.timezone.utc)),
      "v4 keeps bare literals")
try:
    d.guid("1 or 1 eq 1")
    check(False, "a non-GUID id is refused")
except director.DirectorError:
    check(True, "a non-GUID id is refused")

print("\n" + ("all passed" if not bad else f"{bad} FAILED"))
sys.exit(1 if bad else 0)
