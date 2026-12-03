"""Citrix Director's data: the Monitor Service OData API (v4), read-only.

    on-premises   http(s)://<Delivery Controller>/Citrix/Monitor/OData/v4/Data   NTLM, DOMAIN\\user
                  (or .../OData/v3/Data: the v3 service writes dates and ids its own way)
    Citrix Cloud  https://api.cloud.com/monitorodata                           API client id / secret

    d = Director(cfg); d.test(); d.user_report("dana")

Only GET requests are sent. Field names follow Citrix's Monitor Service schema
(Sessions, Connections, Users, Machines, SessionMetrics, ConnectionFailureLogs).
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin

import requests

CONNECTION_STATE = {0: "Unknown", 1: "Connected", 2: "Disconnected", 3: "Ended", 4: "Starting", 5: "Active",
                    6: "Reconnecting", 7: "Not brokered", 8: "Other", 9: "Pending"}
REGISTRATION = {0: "Unknown", 1: "Registered", 2: "Unregistered"}
POWER = {0: "Unknown", 1: "Unavailable", 2: "Off", 3: "On", 4: "Suspended", 5: "Turning on", 6: "Turning off",
         7: "Suspending", 8: "Resuming", 9: "Unmanaged", 10: "Not supported", 11: "VM not found"}
FAULT = {0: "Unknown", 1: "None", 2: "Failed to start", 3: "Stuck on boot", 4: "Unregistered", 5: "At maximum capacity",
         6: "VM not found"}
# ConnectionFailureEnumValue -> (what happened, what the helpdesk does)
FAILURE = {
    2: ("The session could not be prepared on the desktop", "Ask the user to try again; if it repeats, the desktop needs a restart."),
    3: ("The desktop did not register in time", "The desktop is not ready - the virtual apps team should check it."),
    4: ("The connection timed out", "Check the user's internet connection and try again."),
    5: ("No Citrix licence was available", "Escalate to the virtual apps team (licensing)."),
    6: ("The launch ticket expired", "Ask the user to close Workspace and launch the app again."),
    8: ("The launch failed", "Ask the user to try again; escalate if it repeats."),
    9: ("The desktop is in maintenance mode", "Escalate: the desktop or delivery group is in maintenance."),
    10: ("The application is disabled", "Escalate to the virtual apps team."),
    11: ("The licence feature was refused", "Escalate to the virtual apps team (licensing)."),
    12: ("No desktop was available", "No free desktop in the pool - escalate to the virtual apps team."),
    13: ("The session limit was reached", "The user has too many sessions - log off an old one."),
    14: ("The protocol is not allowed", "Escalate to the virtual apps team."),
    15: ("The resource is not available", "Escalate to the virtual apps team."),
    16: ("Reconnecting an active session is disabled", "Ask the user to log off the old session first."),
    17: ("There was no session to reconnect to", "Ask the user to launch the app again."),
    18: ("The desktop could not be powered on", "Escalate: the desktop failed to start."),
    19: ("The connection was refused", "Escalate to the virtual apps team."),
    20: ("The configuration could not be applied", "Escalate to the virtual apps team."),
    21: ("The application has no free instances", "Escalate: application instance limit reached."),
    22: ("The user reached their application instance limit", "Ask the user to close the extra copies of the app."),
    23: ("A communication error between Citrix components", "Escalate to the virtual apps team."),
    26: ("The user cancelled the launch", "Nothing to fix - the user closed the launch."),
    27: ("The Gateway could not connect the session", "The NetScaler Gateway could not reach the desktop - escalate to the network / system team."),
    28: ("The desktop could not be reached on the network", "Network problem between the Gateway and the desktop - escalate to the network team."),
    29: ("The HDX handshake failed", "Ask the user to update Citrix Workspace app and try again."),
    100: ("No machine was available", "No free desktop - escalate to the virtual apps team."),
    101: ("The machine is not working", "The desktop is faulty - escalate to the virtual apps team."),
}


def _q(s: str) -> str:
    """An OData string literal's content (single quotes doubled)."""
    return str(s).replace("'", "''")


def _when(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_MS_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")


def parse_time(v):
    if not v:
        return None
    m = _MS_DATE.match(str(v))
    if m:                                            # OData v3 verbose JSON: /Date(1733220000000)/
        return datetime.fromtimestamp(int(m.group(1)) / 1000, timezone.utc)
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)     # the Monitor Service keeps UTC


class DirectorError(Exception):
    pass


class Director:
    def __init__(self, cfg: dict):
        self.cfg = cfg or {}
        self.mode = self.cfg.get("mode") or "onprem"
        self.timeout = int(self.cfg.get("timeout") or 15)
        self._token, self._token_exp = None, 0
        s = requests.Session()
        s.headers.update({"Accept": "application/json"})
        verify = self.cfg.get("verify_tls", True)
        s.verify = verify if isinstance(verify, bool) else True
        if self.mode == "onprem":
            from requests_ntlm import HttpNtlmAuth
            s.auth = HttpNtlmAuth(self.cfg.get("username") or "", self.cfg.get("password") or "")
            self.base = str(self.cfg.get("url") or "").rstrip("/")
            if re.search(r"/OData/v\d+$", self.base, re.I):     # as Get-MonitorServiceInstance prints it
                self.base += "/Data"
        else:
            self.base = "https://api.cloud.com/monitorodata"
        # OData v1-v3 (WCF Data Services) on an older or differently set up
        # Controller; v4 everywhere else
        m = re.search(r"/OData/v(\d+)(?:/|$)", self.base, re.I)
        self.v3 = bool(m and int(m.group(1)) < 4)
        if self.v3:
            s.headers.update({"Accept": "application/json;odata=verbose", "MaxDataServiceVersion": "3.0",
                              "DataServiceVersion": "1.0"})
        self.s = s

    # literals in a $filter: v4 writes them bare, v3 typed
    def when(self, dt: datetime) -> str:
        if self.v3:
            return "datetime'" + dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "'"
        return _when(dt)

    def guid(self, v) -> str:
        v = str(v)
        if not re.fullmatch(r"[0-9A-Fa-f-]{36}", v):
            raise DirectorError("Director returned an id that is not a GUID")
        return f"guid'{v}'" if self.v3 else v

    # ---------------------------------------------------------- transport
    def _cloud_headers(self):
        if not self._token or time.time() > self._token_exp - 120:
            r = requests.post("https://api.cloud.com/cctrustoauth2/root/tokens/clients",
                              data={"grant_type": "client_credentials", "client_id": self.cfg.get("client_id") or "",
                                    "client_secret": self.cfg.get("client_secret") or ""},
                              headers={"Accept": "application/json"}, timeout=self.timeout)
            if r.status_code != 200:
                raise DirectorError(f"Citrix Cloud refused the API client (HTTP {r.status_code})")
            j = r.json()
            self._token = j.get("access_token")
            self._token_exp = time.time() + int(j.get("expires_in") or 3600)
        return {"Authorization": f"CwsAuth Bearer={self._token}", "Citrix-CustomerId": self.cfg.get("customer_id") or ""}

    def get(self, entity: str, params=None, max_rows=500) -> list:
        url = f"{self.base}/{entity}"
        out = []
        headers = self._cloud_headers() if self.mode == "cloud" else {}
        while url and len(out) < max_rows:
            try:
                r = self.s.get(url, params=params, headers=headers, timeout=self.timeout)
            except requests.RequestException as e:
                raise DirectorError(f"Director could not be reached: {str(e)[:160]}")
            if r.status_code == 401:
                raise DirectorError("Director refused the account (401) - check the user name (DOMAIN\\user) and password, "
                                    "and that it is a Citrix administrator (read-only is enough).")
            if r.status_code == 404 and self.mode == "onprem":
                raise DirectorError("Director answered 404 - no Monitor Service at this address. On the Controller, "
                                    "Get-MonitorServiceInstance lists the OData addresses: use one with /Data at the end "
                                    "(http://<controller>/Citrix/Monitor/OData/v4/Data, or v3), usually http, not https.")
            if r.status_code != 200:
                raise DirectorError(f"Director answered HTTP {r.status_code} for {entity}")
            try:
                j = r.json()
            except ValueError:
                raise DirectorError("Director's answer is not JSON - is the URL the OData address (.../Citrix/Monitor/OData/v4/Data)?")
            nxt = None
            if isinstance(j, dict) and isinstance(j.get("d"), (dict, list)):   # v3 verbose JSON
                d = j["d"]
                rows = d.get("results") if isinstance(d, dict) else d
                nxt = d.get("__next") if isinstance(d, dict) else None
                if isinstance(d, dict) and rows is None:
                    rows = [d]
            else:
                rows = j.get("value") if isinstance(j, dict) else None
                if rows is None:
                    rows = [j] if isinstance(j, dict) else []
                if isinstance(j, dict):
                    nxt = j.get("@odata.nextLink") or j.get("odata.nextLink")
            for x in rows or []:
                if isinstance(x, dict):
                    x.pop("__metadata", None)
                    for k, v in list(x.items()):
                        if isinstance(v, str) and v.startswith("/Date("):
                            t = parse_time(v)
                            x[k] = t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else v
                    out.append(x)
            url, params = (urljoin(r.url, nxt) if nxt else None), None   # a next link may be relative
        return out[:max_rows]

    def test(self) -> tuple:
        try:
            rows = self.get("Machines", {"$top": "1", "$select": "Id"}, max_rows=1)
            return True, f"Connected to Director ({'Citrix Cloud' if self.mode == 'cloud' else self.base}); {'machines found' if rows else 'no machines listed'}."
        except DirectorError as e:
            return False, str(e)
        except Exception as e:
            return False, f"{type(e).__name__}: {str(e)[:200]}"

    # ---------------------------------------------------------- one user
    def find_user(self, name: str):
        short = str(name or "").split("\\")[-1].split("@")[0].strip().lower()
        if not short:
            return None
        flt = (f"endswith(tolower(UserName),'\\{_q(short)}') or tolower(UserName) eq '{_q(short)}' "
               f"or startswith(tolower(Upn),'{_q(short)}@')")
        rows = self.get("Users", {"$filter": flt, "$top": "5"}, max_rows=5)
        return rows[0] if rows else None

    def user_report(self, name: str, hours=24) -> dict:
        """Sessions, connections, machines, latency samples and failures of one user."""
        now = datetime.now(timezone.utc)
        since = self.when(now - timedelta(hours=hours))
        u = self.find_user(name)
        if not u:
            return {"found": False}
        uid = u.get("Id")
        rep = {"found": True, "user": {k: u.get(k) for k in ("UserName", "Upn", "FullName", "Domain")}, "sessions": [], "failures": []}
        errors = {}
        try:
            sess = self.get("Sessions", {"$filter": f"UserId eq {uid} and (EndDate eq null or EndDate gt {since})",
                                         "$orderby": "StartDate desc", "$top": "5"}, max_rows=5)
        except DirectorError as e:
            sess, errors["sessions"] = [], str(e)
        for se in sess[:3]:
            key = se.get("SessionKey")
            item = {"key": key, "state": CONNECTION_STATE.get(se.get("ConnectionState"), str(se.get("ConnectionState"))),
                    "state_since": se.get("ConnectionStateChangeDate"), "start": se.get("StartDate"),
                    "end": se.get("EndDate"), "logon_ms": se.get("LogOnDuration"),
                    "type": "Desktop" if se.get("SessionType") == 0 else "Application"}
            cid = se.get("CurrentConnectionId")
            try:
                conns = self.get("Connections", {"$filter": f"Id eq {cid}" if cid else f"SessionKey eq {self.guid(key)}",
                                                 "$orderby": "LogOnStartDate desc", "$top": "1"}, max_rows=1)
                item["connection"] = conns[0] if conns else None
            except DirectorError as e:
                errors["connections"] = str(e)
            mid = se.get("MachineId")
            if mid:
                try:
                    m = self.get("Machines", {"$filter": f"Id eq {self.guid(mid)}"}, max_rows=1)
                    item["machine"] = m[0] if m else None
                except DirectorError as e:
                    errors["machines"] = str(e)
            if key and item["state"] in ("Active", "Connected", "Reconnecting"):
                try:
                    item["metrics"] = self.get("SessionMetrics", {
                        "$filter": f"SessionId eq {self.guid(key)} and CollectedDate gt {self.when(now - timedelta(minutes=60))}",
                        "$orderby": "CollectedDate desc", "$top": "30"}, max_rows=30)
                except DirectorError as e:
                    errors["metrics"] = str(e)
            rep["sessions"].append(item)
        try:
            rep["failures"] = self.get("ConnectionFailureLogs", {"$filter": f"UserId eq {uid} and FailureDate gt {since}",
                                                                 "$orderby": "FailureDate desc", "$top": "10"}, max_rows=10)
        except DirectorError as e:
            errors["failures"] = str(e)
        rep["errors"] = errors
        return rep


# ---------------------------------------------------------- reading a report
def logon_steps(conn: dict) -> list:
    """[(step, seconds)] from a Connections row's start/end pairs."""
    if not conn:
        return []
    pairs = (("Brokering", "LogOnStartDate", "BrokeringDate"), ("Desktop start", "VMStartStartDate", "VMStartEndDate"),
             ("HDX connection", "HdxStartDate", "HdxEndDate"), ("Group policies", "GpoStartDate", "GpoEndDate"),
             ("Logon scripts", "LogOnScriptsStartDate", "LogOnScriptsEndDate"),
             ("Profile load", "ProfileLoadStartDate", "ProfileLoadEndDate"),
             ("Interactive session", "InteractiveStartDate", "InteractiveEndDate"))
    out = []
    for name, a, b in pairs:
        ta, tb = parse_time(conn.get(a)), parse_time(conn.get(b))
        if ta and tb and tb >= ta:
            out.append((name, round((tb - ta).total_seconds(), 1)))
    if conn.get("AuthenticationDuration"):
        try:
            out.append(("Authentication", round(float(conn["AuthenticationDuration"]) / 1000, 1)))
        except (TypeError, ValueError):
            pass
    return out


def latency(metrics: list) -> dict:
    """The median of the recent samples: ICA RTT and, when the data has them,
    network latency and the WAN / data-centre split."""
    def med(key):
        vals = sorted(float(m[key]) for m in metrics or [] if isinstance(m.get(key), (int, float)) and m[key] >= 0)
        return round(vals[len(vals) // 2]) if vals else None
    return {"rtt": med("IcaRttMS"), "latency": med("IcaLatency"), "wan": med("WanLatency"), "dc": med("DcLatency"),
            "samples": len(metrics or [])}
