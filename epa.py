"""Endpoint Analysis (EPA): what the NetScaler checks on a user's device, in words
a helpdesk can say to the user, and EPA failures found in the appliance's log.

    checks(nitro)          the EPA checks configured: nFactor EPA actions, classic
                           pre-authentication policies, session-policy client security
    explain(expression)    ["an antivirus, with real-time protection on", ...]
    parse(module, event, body)   an EPA failure log line -> event fields, or None
    attempts(events, logins)     the failures grouped per attempt (Case ID), with the
                                 exact failed checks and, when known, the user
"""
from __future__ import annotations

import re

# (pattern, words). Matched against the expression, case-insensitive; every match adds its words.
_RULES = (
    (r"ANTIVIR|CLIENT\.APPLICATION\.AV\b|[_-]AV[_(]|\bAV_", "an antivirus program"),
    (r"RTP_==_TRUE|REAL.?TIME", "the antivirus real-time protection turned on"),
    (r"(DEF|DEFINITION)[A-Z_]*_(<=|<|LE)_?(\d+)", "virus definitions updated in the last {3} days"),
    (r"LAST_?(SCAN|FULL_?SCAN)[A-Z_]*_(<=|<)_?(\d+)", "a full virus scan in the last {3} days"),
    (r"ANTISPY|ANTI-SPY|\bAS_", "an anti-spyware program"),
    (r"FIREWALL|CLIENT\.APPLICATION\.FW\b|[_-]FW[_(]", "the firewall turned on"),
    (r"PATCH|WSUS|MISSING_?UPD|WIN-?UPDATE|SECURITY_?UPDATE", "the latest Windows / macOS updates installed"),
    (r"HD_?ENCRYPT|DISK.?ENCRYPT|BITLOCKER|FILEVAULT|ENCRYPTION", "disk encryption (BitLocker / FileVault) turned on"),
    (r"CLIENT\.OS\(([^)]+)\)", "a supported operating system ({1})"),
    (r"\bos_\d+_([A-Za-z0-9._-]+)", "a supported operating system ({1})"),
    (r"CLIENT\.SYSTEM\.DOMAIN|MACHINE_?DOMAIN|DOMAIN_?CHECK|DOMAIN-?JOIN", "a company computer, joined to the company domain"),
    (r"DEVICE.?CERT|CLIENT\.SYSTEM\.CERT|CERTIFICATE", "the company device certificate installed"),
    (r"CLIENT\.REG\(|REGISTRY|_REG_", "a company setting (registry key) on the computer"),
    (r"CLIENT\.FILE\(([^)]+)\)", "a required file on the computer ({1})"),
    (r"CLIENT\.APPLICATION\.PROCESS\(([^)]+)\)", "the program {1} running"),
    (r"CLIENT\.SVC\(([^)]+)\)", "the {1} service running"),
    (r"MAC_?ADDR|CLIENT\.SYSTEM\.MAC|\bMAC\b", "a registered network card (MAC address)"),
    (r"BROWSER", "a supported web browser"),
    (r"HARD_?DISK|DISK_?SPACE", "enough free disk space"),
)


def explain(expression: str) -> list:
    """Plain-language requirements in an EPA expression (empty when nothing is recognised)."""
    text = str(expression or "")
    out = []
    for pat, words in _RULES:
        for m in re.finditer(pat, text, re.I):
            groups = [m.group(0)] + [g or "" for g in m.groups()]
            try:
                w = words.format(*groups)
            except (IndexError, KeyError):
                w = words
            w = w.replace("_", " ").strip()
            if w not in out:
                out.append(w)
            break
    return out


def _rows(d, key):
    v = (d or {}).get(key) if isinstance(d, dict) else None
    if isinstance(v, dict):
        return [v]
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def checks(nitro) -> list:
    """Every EPA check configured on the appliance: [{kind, name, expression, requires, ...}]."""
    out = []

    def get(path, key):
        try:
            return _rows(nitro._get(path, custom_timeout=6) or {}, key)
        except Exception:
            return []
    for a in get("/config/epaaction", "epaaction"):                       # nFactor EPA
        expr = str(a.get("csecexpr") or "")
        out.append({"kind": "nFactor EPA action", "name": str(a.get("name") or ""), "expression": expr,
                    "requires": explain(expr), "quarantine_group": str(a.get("quarantinegroup") or ""),
                    "default_group": str(a.get("defaultepagroup") or "")})
    acts = {str(a.get("name") or ""): a for a in get("/config/aaapreauthenticationaction", "aaapreauthenticationaction")}
    for p in get("/config/aaapreauthenticationpolicy", "aaapreauthenticationpolicy"):   # classic pre-authentication
        expr = str(p.get("rule") or "")
        act = acts.get(str(p.get("reqaction") or ""), {})
        out.append({"kind": "Pre-authentication policy", "name": str(p.get("name") or ""), "expression": expr,
                    "requires": explain(expr), "action": str(act.get("preauthenticationaction") or "")})
    for a in get("/config/vpnsessionaction", "vpnsessionaction"):          # classic session client security
        expr = str(a.get("clientsecurity") or "")
        if expr:
            out.append({"kind": "Session policy client security", "name": str(a.get("name") or ""), "expression": expr,
                        "requires": explain(expr), "message": str(a.get("clientsecuritymessage") or ""),
                        "group": str(a.get("clientsecuritygroup") or "")})
    return out


# --------------------------------------------------------------- log lines
# With client security logging on (set vpn parameter -clientSecurityLog ON) the
# Gateway writes, for every failed scan of a pre-/post-authentication EPA check
# (before the sign-in the lines carry the Case ID, after it "User dana:" / "User: dana"):
#
#   SSLVPN CLISEC_EXP_EVAL ... : CaseID 38136: - Client IP <ip> - Vserver <ip:port>
#       - Client security check <the expression> FAILED(3) on the client machine
#   SSLVPN CLISEC_CHECK ... : CaseID: 38136 - Client IP <ip> - Vserver <ip:port>
#       - Client_security_expression "<the expression>" - Client_security_check "Failed - User not allowed to login"
#
# The Case ID is what the user sees on the EPA error page. nFactor EPA adds lines
# such as "ns_aaa_nfactor_epa_eval: Evaluation to deny, Reason:2" and "nFactor EPA:
# Skip ... due to epa failed and quarantine group is configured". None of them name
# the user when the scan runs before the sign-in (see attempts()); a post-authentication
# scan's lines do.
#
# Only these lines are EPA events. A Gateway LOGIN / LOGOUT / ICA line is never one,
# even when its group list holds a group called "EPA-Failed" or "Quarantine".
_SESSION_EVENTS = re.compile(r"^(LOGIN|LOGOUT|ICASTART|ICAEND\w*|TCPCONNSTAT|UDPFLOWSTAT|HTTPREQUEST|"
                             r"\w*RESOURCEACCESS\w*|REMOVE_SESSION\w*|CHANGEIP\w*|LOGIN_FAILED|\w*LOCK\w*)$", re.I)
_FAILED = re.compile(r"\b(FAILED|FAIL|FAILURE|DENY|DENIED|QUARANTIN\w*|NOT\s+ALLOWED)\b", re.I)
_PASSED = re.compile(r"\b(PASSED|SUCCESS(FUL)?|SUCCEEDED|ALLOW(ED)?)\b", re.I)
_CASE = re.compile(r"\bCase\s*ID\s*:?\s*(\d+)", re.I)
_CIP = re.compile(r"\bClient[\s_]*IP\s*:?\s*([0-9A-Fa-f:.]{3,45}[0-9A-Fa-f])", re.I)
_VS = re.compile(r"\bVserver\s*:?\s*([0-9A-Fa-f:.\[\]]+:\d+|\S+)", re.I)
# "User: dana - ClientIP ..." (CLISEC_CHECK after the sign-in), "User dana: - ClientIP ..."
# (CLISEC_EXP_EVAL after the sign-in) and "User dana - Client_ip ..." (AAA). The name
# never keeps the colon the scan line puts after it.
_USER = re.compile(r"\bUser(?:name)?(?:\s*:\s*|\s+)\"?([^\s\",|]+?)\"?:?\s+-\s", re.I)
_SCAN = re.compile(r"Client\s+security\s+check\s+(?P<expr>.+?)\s+(?P<res>(?:FAILED|PASSED|SUCCESS\w*|ERROR)\s*(?:\(\s*-?\d+\s*\))?)"
                   r"(?P<tail>\s+on\s+the\s+client\s+machine.*)?\s*$", re.I | re.S)
_SUMMARY_EXPR = re.compile(r'Client_security_expression\s*:?\s*"((?:\\"|[^"])*)"', re.I)
_SUMMARY_RES = re.compile(r'Client_security_check\s*:?\s*"((?:\\"|[^"])*)"', re.I)
_ANY_EXPR = re.compile(r'(?:expression|expr|csecexpr)\s*[:=]?\s*"((?:\\"|[^"])+)"', re.I)
_NF_REASON = re.compile(r"Reason\s*[:=]\s*(-?\d+)", re.I)
_CODE = re.compile(r"\(\s*(-?\d+)\s*\)")


def _clean_expr(text: str) -> str:
    return str(text or "").replace('\\"', '"').strip().strip('"').strip()


def parse(module: str, event: str, body: str):
    """An EPA failure line -> event fields, or None (a passed scan, or not an EPA line)."""
    ev = str(event or "").upper()
    mod = str(module or "").upper()
    text = str(body or "").strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1].strip()
    if _SESSION_EVENTS.match(ev):
        return None
    low = text.lower()
    nfactor = "nfactor_epa" in low or "nfactor epa" in low or ("epa" in low and "quarantine group" in low)
    if not (ev.startswith("CLISEC") or "EPA" in ev or "CSEC" in ev or nfactor):
        return None
    if mod not in ("SSLVPN", "AAA", "AAATM", "EPA", "VPN", "NSAAA", "") and not nfactor:
        return None
    case = _CASE.search(text)
    cip = _CIP.search(text)
    vs = _VS.search(text)
    user = _USER.search(text)
    fields = {"case_id": case.group(1) if case else "", "vserver": vs.group(1).rstrip(",") if vs else ""}
    scan = _SCAN.search(text)
    if scan:                                                   # one scan (CLISEC_EXP_EVAL)
        res = re.sub(r"\s+", "", scan.group("res")).upper()
        if not res.startswith("FAIL") and not res.startswith("ERROR"):
            return None
        expr = _clean_expr(scan.group("expr"))
        code = _CODE.search(res)
        fields.update(expression=expr, result=res + ((" " + scan.group("tail").strip()) if scan.group("tail") else ""),
                      result_code=code.group(1) if code else "", step="scan")
        message = f"Failed check: {expr}" + (f" - {res}" if res else "")
    elif _SUMMARY_RES.search(text) or _SUMMARY_EXPR.search(text):  # the outcome (CLISEC_CHECK)
        r = _SUMMARY_RES.search(text)
        res = _clean_expr(r.group(1)) if r else ""
        if res and not _FAILED.search(res):
            return None
        if not res and not _FAILED.search(text):
            return None
        x = _SUMMARY_EXPR.search(text)
        expr = _clean_expr(x.group(1)) if x else ""
        fields.update(expression=expr, result=res or "Failed", step="outcome")
        message = res or "Device check failed"
    elif nfactor:                                              # nFactor EPA
        if not _FAILED.search(text):
            return None
        reason = _NF_REASON.search(text)
        fields.update(result=text[:300], result_code=reason.group(1) if reason else "", step="nfactor",
                      quarantined="yes" if "quarantine" in low else "")
        message = ("Device check failed - the user was put in the quarantine group" if "quarantine" in low
                   else "Device check failed (nFactor EPA)" + (f", reason {reason.group(1)}" if reason else ""))
    else:                                                      # another EPA event
        if not _FAILED.search(text) or (_PASSED.search(text) and not _FAILED.search(text)):
            return None
        x = _ANY_EXPR.search(text)
        expr = _clean_expr(x.group(1)) if x else ""
        fields.update(expression=expr, result=text[:300], step="other")
        message = text[:300]
    req = explain(fields.get("expression", ""))
    if req:
        fields["requires"] = "; ".join(req)
    return {"kind": "epa_fail", "etype": (ev or "EPA")[:60],
            "username": user.group(1).strip() if user else "", "client_ip": cip.group(1) if cip else "",
            "url": fields["vserver"], "session": fields["case_id"], "action": "failed",
            "message": message[:1000], "fields": {k: v for k, v in fields.items() if v}}


def attempts(events, logins=()) -> list:
    """EPA failure events -> one entry per attempt (a Case ID, or one address within
    a minute), newest first: {when, case_id, client_ip, vserver, user, user_from,
    failed: [{expression, result, requires}], outcome, quarantined, lines}.

    `logins` are sign-in events (with a user and an address) used to name the user
    of an attempt that does not: the same address within an hour around it."""
    groups = {}
    for e in sorted((e for e in events if e.get("kind") == "epa_fail"), key=lambda e: e.get("ts") or 0):
        f = e.get("fields") or e.get("detail") or {}
        if isinstance(f, str):
            f = {}
        cid = f.get("case_id") or e.get("session") or ""
        ip = e.get("client_ip") or ""
        k = ("case", cid, e.get("node")) if cid else ("ip", ip, int((e.get("ts") or 0) // 60))
        g = groups.setdefault(k, {"when": e.get("ts") or 0, "case_id": cid, "client_ip": ip, "vserver": f.get("vserver", ""),
                                  "user": e.get("username") or "", "user_from": "log" if e.get("username") else "",
                                  "failed": [], "outcome": "", "quarantined": False, "lines": []})
        g["when"] = max(g["when"], e.get("ts") or 0)
        g["client_ip"] = g["client_ip"] or ip
        g["vserver"] = g["vserver"] or f.get("vserver", "")
        if e.get("username") and not g["user"]:
            g["user"], g["user_from"] = e["username"], "log"
        step = f.get("step")
        if step == "outcome":
            g["outcome"] = f.get("result") or g["outcome"]
        if f.get("quarantined"):
            g["quarantined"] = True
        if step in ("scan", "other", "nfactor") or (step == "outcome" and f.get("expression")):
            item = {"expression": f.get("expression", ""), "result": f.get("result", ""),
                    "requires": [x for x in str(f.get("requires") or "").split("; ") if x], "_from": step}
            same = next((x for x in g["failed"] if x["expression"] and x["expression"] == item["expression"]), None)
            if same:
                if step == "scan":                 # the scan line says how it failed
                    same["result"] = item["result"]
            else:
                g["failed"].append(item)
        if len(g["lines"]) < 10 and e.get("raw"):
            g["lines"].append(str(e["raw"])[:600])
    out = list(groups.values())
    for g in out:
        # the scan lines name the checks that failed; the outcome line only repeats
        # the whole policy expression - keep it only when no scan line was logged
        if any(x["_from"] != "outcome" for x in g["failed"]):
            g["failed"] = [x for x in g["failed"] if x["_from"] != "outcome"]
        for x in g["failed"]:
            x.pop("_from", None)
    named = sorted((x for x in logins if x.get("username") and x.get("client_ip")), key=lambda x: x.get("ts") or 0)
    for g in out:
        if g["user"] or not g["client_ip"]:
            continue
        near = [x for x in named if x["client_ip"] == g["client_ip"] and abs((x.get("ts") or 0) - g["when"]) <= 3600]
        if near:
            best = min(near, key=lambda x: abs((x.get("ts") or 0) - g["when"]))
            g["user"], g["user_from"] = best["username"], "address"
    out.sort(key=lambda g: g["when"], reverse=True)
    return out


def logging_on(nitro):
    """Whether the Gateway logs each failed EPA scan (vpn parameter clientSecurityLog):
    True / False, or None when it cannot be read."""
    try:
        d = nitro._get("/config/vpnparameter", custom_timeout=5) or {}
    except Exception:
        return None
    v = d.get("vpnparameter")
    v = v[0] if isinstance(v, list) and v else v
    if not isinstance(v, dict):
        return None
    val = str(v.get("clientsecuritylog") or "").upper()
    return True if val == "ON" else False if val == "OFF" else None
