"""Roles, and the local and directory accounts that get them.

Each role opens its own tabs. Everyone can switch between instances.

    helpdesk   Sessions (with the user troubleshooting card) and Unlock User
    system     All Instances, Overview, Applications, Failover, Certificates, the
               hardening checklist of the Security tab - and the Settings
    security   Sessions and the whole Security tab (activity, TLS test, review)
    ciso       the Security review only

The built-in admin account (auth_config.json) sees and does everything. A user
with several roles (their own and their groups') gets all of them together.

    local_users   [{username, password_hash, roles: [...]}]       sign in with "Local"
    local_groups  [{name, roles, members: [local user names]}]
    ldap_users    [{username, roles}]                             sign in with "LDAP"
    ldap_groups   [{group (a DN or a name), roles}]
    ldap_default_roles  for a directory user with no entry of their own ([] refuses them)
"""
from __future__ import annotations

import re

ROLES = ("helpdesk", "system", "security", "ciso")
LABEL = {"helpdesk": "Helpdesk", "system": "System team", "security": "Security team", "ciso": "CISO", "admin": "Administrator"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\ -]{0,127}$")

TABS = ("wall", "overview", "applications", "failover", "sessions", "security", "certificates", "unlock")
VIEWS = ("policies", "settings", "platform", "activity", "tls", "review")
ACTIONS = ("unlock", "checklist_mark", "review_mark", "tls", "settings")

CAPS = {
    "helpdesk": {"tabs": {"sessions", "unlock"}, "views": set(), "actions": {"unlock"}},
    "system": {"tabs": {"wall", "overview", "applications", "failover", "security", "certificates"},
               "views": {"policies", "settings", "platform"}, "actions": {"checklist_mark", "settings"}},
    "security": {"tabs": {"sessions", "security"}, "views": set(VIEWS), "actions": {"checklist_mark", "review_mark", "tls"}},
    "ciso": {"tabs": {"security"}, "views": {"review"}, "actions": {"review_mark"}},
}
ALL = {"tabs": set(TABS), "views": set(VIEWS), "actions": set(ACTIONS)}

# 1.29.0 had levels; a level becomes the roles that cover what it allowed.
_LEGACY = {"owner": list(ROLES), "write": ["helpdesk", "security", "ciso"], "read": ["ciso"], "none": []}


def caps(roles, admin=False) -> dict:
    if admin:
        return {k: set(v) for k, v in ALL.items()}
    out = {"tabs": set(), "views": set(), "actions": set()}
    for r in roles or []:
        for k in out:
            out[k] |= CAPS.get(r, {}).get(k, set())
    return out


def caps_json(c) -> dict:
    return {k: sorted(v) for k, v in c.items()}


def _roles(entry) -> list:
    """The roles of a stored entry: a list of role names, or a 1.29.0 level."""
    v = entry.get("roles") if isinstance(entry, dict) else None
    if isinstance(v, list):
        return [r for r in ROLES if r in v]
    lvl = entry.get("role") if isinstance(entry, dict) else None
    if lvl in _LEGACY:
        return list(_LEGACY[lvl])
    if lvl in ROLES:
        return [lvl]
    return []


def default_config(ldap_enabled: bool) -> dict:
    # Before 1.29.0 every directory user who could sign in could do everything: a
    # dashboard that already uses LDAP keeps that until someone chooses otherwise.
    return {"local_users": [], "local_groups": [], "ldap_users": [], "ldap_groups": [],
            "ldap_default_roles": list(ROLES) if ldap_enabled else []}


def clean(doc, ldap_enabled=False) -> dict:
    """Only well-formed entries with at least one role; names unique (case-insensitive)."""
    out = default_config(ldap_enabled)
    if not isinstance(doc, dict):
        return out
    if isinstance(doc.get("ldap_default_roles"), list):
        out["ldap_default_roles"] = [r for r in ROLES if r in doc["ldap_default_roles"]]
    elif doc.get("ldap_default_role") in _LEGACY or doc.get("ldap_default_role") in ROLES:
        out["ldap_default_roles"] = _roles({"role": doc["ldap_default_role"]})
    seen = set()
    for u in doc.get("local_users") or []:
        if not isinstance(u, dict):
            continue
        name, roles = str(u.get("username") or "").strip(), _roles(u)
        h = u.get("password_hash")
        if not NAME_RE.match(name) or name.lower() in seen or not isinstance(h, str) or not h:
            continue
        seen.add(name.lower())
        out["local_users"].append({"username": name, "password_hash": h, "roles": roles,
                                   "created": str(u.get("created") or "")[:40], "last_login": str(u.get("last_login") or "")[:40]})
    users = {u["username"].lower() for u in out["local_users"]}
    seen = set()
    for g in doc.get("local_groups") or []:
        if not isinstance(g, dict):
            continue
        name, roles = str(g.get("name") or "").strip(), _roles(g)
        if not NAME_RE.match(name) or name.lower() in seen or not roles:
            continue
        seen.add(name.lower())
        members = sorted({str(m) for m in g.get("members") or [] if str(m).lower() in users}, key=str.lower)
        out["local_groups"].append({"name": name, "roles": roles, "members": members})
    seen = set()
    for u in doc.get("ldap_users") or []:
        if not isinstance(u, dict):
            continue
        name, roles = str(u.get("username") or "").strip(), _roles(u)
        if not NAME_RE.match(name) or name.lower() in seen or not roles:
            continue
        seen.add(name.lower())
        out["ldap_users"].append({"username": name, "roles": roles})
    seen = set()
    for g in doc.get("ldap_groups") or []:
        if not isinstance(g, dict):
            continue
        grp, roles = str(g.get("group") or "").strip()[:500], _roles(g)
        if not grp or grp.lower() in seen or not roles or any(c in grp for c in "()*\x00"):
            continue
        seen.add(grp.lower())
        out["ldap_groups"].append({"group": grp, "roles": roles})
    return out


def public(cfg: dict) -> dict:
    """The configuration without password hashes."""
    return {"local_users": [{k: v for k, v in u.items() if k != "password_hash"} for u in cfg.get("local_users", [])],
            "local_groups": cfg.get("local_groups", []), "ldap_users": cfg.get("ldap_users", []),
            "ldap_groups": cfg.get("ldap_groups", []), "ldap_default_roles": cfg.get("ldap_default_roles", [])}


def local_user(cfg: dict, username: str):
    n = str(username or "").lower()
    return next((u for u in cfg.get("local_users", []) if u["username"].lower() == n), None)


def local_roles(cfg: dict, username: str):
    """A local account's roles (its own and its groups'); None when it does not exist."""
    u = local_user(cfg, username)
    if not u:
        return None
    n = u["username"].lower()
    roles = set(u.get("roles") or [])
    for g in cfg.get("local_groups", []):
        if n in {m.lower() for m in g.get("members", [])}:
            roles |= set(g.get("roles") or [])
    return [r for r in ROLES if r in roles]


def ldap_roles(cfg: dict, username: str, in_group, allowed_group_ok: bool) -> tuple:
    """(roles, why) for a directory user. `in_group(group)` says whether the user is
    in that group (DN or name); `allowed_group_ok` is the LDAP settings' allowed-group
    check (True when none is set). A user with an entry of their own, or in a group
    with an entry, gets those roles even outside the allowed group."""
    n = str(username or "").lower()
    roles, why = set(), []
    for u in cfg.get("ldap_users", []):
        if u["username"].lower() == n:
            roles |= set(u["roles"]); why.append("user " + u["username"])
    for g in cfg.get("ldap_groups", []):
        try:
            hit = in_group(g["group"])
        except Exception:
            hit = False
        if hit:
            roles |= set(g["roles"]); why.append("group " + g["group"])
    if roles:
        return [r for r in ROLES if r in roles], ", ".join(why)
    if allowed_group_ok and cfg.get("ldap_default_roles"):
        return list(cfg["ldap_default_roles"]), "directory default"
    return [], "no entry, and no default roles" if allowed_group_ok else "not in the allowed group"


def label(roles, admin=False) -> str:
    if admin:
        return LABEL["admin"]
    return " + ".join(LABEL[r] for r in ROLES if r in (roles or [])) or "No access"


# ------------------------------------------------------------------ which API needs what
# (path prefix, methods or None for all, (kind, name)); the first match decides.
# kind: tab | view | views (any of) | action | any
API_RULES = (
    ("/api/instances-health", None, ("tab", "wall")),
    ("/api/instances", None, ("any", "")),
    ("/api/caps", None, ("any", "")),
    ("/api/ping", None, ("any", "")),
    ("/api/ha-status", None, ("any", "")),
    ("/api/appliance/status", None, ("any", "")),
    ("/api/tls-ca", None, ("any", "")),
    ("/api/database", ("GET",), ("any", "")),
    ("/api/system-stats", None, ("tab", "overview")),
    ("/api/history-stats", None, ("tab", "overview")),
    ("/api/sdx/overview", None, ("tab", "overview")),
    ("/api/lb-vservers", None, ("tab", "applications")),
    ("/api/services", None, ("tab", "applications")),
    ("/api/certificates", None, ("tab", "certificates")),
    ("/api/failover-history", None, ("tab", "failover")),
    ("/api/user-sessions", None, ("tab", "sessions")),
    ("/api/session-ica", None, ("tab", "sessions")),
    ("/api/troubleshoot", None, ("tab", "sessions")),
    ("/api/unlock-user", None, ("action", "unlock")),
    ("/api/security/checklist", None, ("views", "policies settings platform")),
    ("/api/security/mark", None, ("action", "checklist_mark")),
    ("/api/security/activity", None, ("view", "activity")),
    ("/api/security/events", None, ("view", "activity")),
    ("/api/posture/review", None, ("view", "review")),
    ("/api/posture/mark", None, ("views", "review tls")),          # the endpoint checks the kind of mark
    ("/api/posture/tls/scan", None, ("action", "tls")),
    ("/api/posture/tls", None, ("view", "tls")),
    # everything else under /api/ is a setting: settings, LDAP, database, accounts,
    # certificates of the dashboard, DNS, upgrades, Director, debug dumps
)


def api_need(path: str, method: str):
    for prefix, methods, need in API_RULES:
        if (path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + "?")) and (methods is None or method in methods):
            return need
    return ("action", "settings")


def allowed(c: dict, need) -> bool:
    kind, name = need
    if kind == "any":
        return True
    if kind == "tab":
        return name in c["tabs"]
    if kind == "view":
        return name in c["views"]
    if kind == "views":
        return bool(set(name.split()) & c["views"])
    return name in c["actions"]
