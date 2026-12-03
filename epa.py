"""Endpoint Analysis (EPA): what the NetScaler checks on a user's device, in words
a helpdesk can say to the user, and EPA failures found in the appliance's log.

    checks(nitro)          the EPA checks configured: nFactor EPA actions, classic
                           pre-authentication policies, session-policy client security
    explain(expression)    ["an antivirus, with real-time protection on", ...]
    parse(module, event, body)   an EPA failure log line -> event fields, or None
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
_FAIL = re.compile(r"\b(fail(ed|ure)?|denied|not\s+met|quarantin\w*|did\s+not\s+pass|unsuccessful)\b", re.I)
_EPA = re.compile(r"\b(EPA|CLISEC\w*|CSEC\w*|client[\s_-]*security|end[\s-]?point\s+analysis|device\s+check|pre-?auth\w*\s+scan)\b", re.I)
_USER = re.compile(r"\bUser(?:name)?\s*[:=]?\s+\"?([^\s\",|]+)", re.I)
_IP = re.compile(r"\b(?:Client_ip|ClientIP|client\s+ip|Source)\s*[:=]?\s*(\d{1,3}(?:\.\d{1,3}){3})", re.I)
_ANYIP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_EXPR = re.compile(r'(?:Client_security_expression|expression|expr|csecexpr)\s*[:=]?\s*"((?:\\"|[^"])+)"', re.I)
_EXPR2 = re.compile(r"((?:CLIENT\.[A-Z_.]+\([^)]*\)[^\"]*)|(?:sys\.client_expr\([^)]*\)))", re.I)
_ACTION = re.compile(r"\b(?:EPA\s*action|epaaction|action|policy)\s*[:=]?\s*\"?([A-Za-z0-9_.-]{2,127})\"?", re.I)


def parse(module: str, event: str, body: str):
    """An EPA failure line (SSLVPN / AAA / AAATM / EPA modules) -> event fields, or None."""
    text = f"{event} {body}"
    if not (_EPA.search(text) and _FAIL.search(text)):
        return None
    if str(module).upper() not in ("SSLVPN", "AAA", "AAATM", "EPA", "VPN", "NSAAA") and "EPA" not in str(event).upper():
        return None
    user = _USER.search(body)
    ip = _IP.search(body) or _ANYIP.search(body)
    expr = _EXPR.search(body) or _EXPR2.search(body)
    act = _ACTION.search(body)
    expression = expr.group(1).replace('\\"', '"') if expr else ""
    fields = {"expression": expression, "epa_action": act.group(1) if act else ""}
    req = explain(expression)
    if req:
        fields["requires"] = "; ".join(req)
    return {"kind": "epa_fail", "etype": str(event or "EPA").upper()[:60],
            "username": user.group(1).strip() if user else "", "client_ip": ip.group(1) if ip else "",
            "action": "failed", "message": body.strip()[:1000], "fields": {k: v for k, v in fields.items() if v}}
