"""Permission levels, and the local and directory accounts that get them.

    read   see every tab and export; change nothing
    write  also act on the NetScalers and mark things: unlock AAA users, checklist
           and security review marks, run TLS tests
    owner  also the Settings: instances, LDAP, database, certificates, DNS,
           upgrades, and these accounts and permissions

The built-in admin account (auth_config.json) is always an owner. Other accounts:

    local_users   [{username, password_hash, role}]           sign in with "Local"
    local_groups  [{name, role, members: [local user names]}]
    ldap_users    [{username, role}]                          sign in with "LDAP"
    ldap_groups   [{group (a DN or a name), role}]
    ldap_default_role   for a directory user with no entry of their own
                        ('none' refuses them)

A user's level is the highest of their own entry and their groups' entries.
"""
from __future__ import annotations

import re

ROLES = ("read", "write", "owner")
RANK = {"none": 0, "read": 1, "write": 2, "owner": 3}
LABEL = {"none": "No access", "read": "Read only", "write": "Write", "owner": "Owner"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\ -]{0,127}$")


def best(*roles) -> str:
    r = max((x for x in roles if x in RANK), key=lambda x: RANK[x], default="none")
    return r


def allows(role: str, need: str) -> bool:
    return RANK.get(role or "none", 0) >= RANK.get(need, 99)


def default_config(ldap_enabled: bool) -> dict:
    # Before 1.29.0 every directory user who could sign in could change everything:
    # a dashboard that already uses LDAP keeps that until someone sets it otherwise.
    return {"local_users": [], "local_groups": [], "ldap_users": [], "ldap_groups": [],
            "ldap_default_role": "owner" if ldap_enabled else "read"}


def clean(doc, ldap_enabled=False) -> dict:
    """Only well-formed entries; names unique (case-insensitive)."""
    out = default_config(ldap_enabled)
    if not isinstance(doc, dict):
        return out
    if doc.get("ldap_default_role") in ("none",) + ROLES:
        out["ldap_default_role"] = doc["ldap_default_role"]
    seen = set()
    for u in doc.get("local_users") or []:
        if not isinstance(u, dict):
            continue
        name = str(u.get("username") or "").strip()
        if not NAME_RE.match(name) or name.lower() in seen or u.get("role") not in ROLES:
            continue
        h = u.get("password_hash")
        if not isinstance(h, str) or not h:
            continue
        seen.add(name.lower())
        out["local_users"].append({"username": name, "password_hash": h, "role": u["role"],
                                   "created": str(u.get("created") or "")[:40], "last_login": str(u.get("last_login") or "")[:40]})
    users = {u["username"].lower() for u in out["local_users"]}
    seen = set()
    for g in doc.get("local_groups") or []:
        if not isinstance(g, dict):
            continue
        name = str(g.get("name") or "").strip()
        if not NAME_RE.match(name) or name.lower() in seen or g.get("role") not in ROLES:
            continue
        seen.add(name.lower())
        members = sorted({str(m) for m in g.get("members") or [] if str(m).lower() in users}, key=str.lower)
        out["local_groups"].append({"name": name, "role": g["role"], "members": members})
    seen = set()
    for u in doc.get("ldap_users") or []:
        if not isinstance(u, dict):
            continue
        name = str(u.get("username") or "").strip()
        if not NAME_RE.match(name) or name.lower() in seen or u.get("role") not in ROLES:
            continue
        seen.add(name.lower())
        out["ldap_users"].append({"username": name, "role": u["role"]})
    seen = set()
    for g in doc.get("ldap_groups") or []:
        if not isinstance(g, dict):
            continue
        grp = str(g.get("group") or "").strip()[:500]
        if not grp or grp.lower() in seen or g.get("role") not in ROLES or any(c in grp for c in "()*\x00"):
            continue
        seen.add(grp.lower())
        out["ldap_groups"].append({"group": grp, "role": g["role"]})
    return out


def public(cfg: dict) -> dict:
    """The configuration without password hashes."""
    return {"local_users": [{k: v for k, v in u.items() if k != "password_hash"} for u in cfg.get("local_users", [])],
            "local_groups": cfg.get("local_groups", []), "ldap_users": cfg.get("ldap_users", []),
            "ldap_groups": cfg.get("ldap_groups", []), "ldap_default_role": cfg.get("ldap_default_role", "read")}


def local_user(cfg: dict, username: str):
    n = str(username or "").lower()
    return next((u for u in cfg.get("local_users", []) if u["username"].lower() == n), None)


def local_role(cfg: dict, username: str) -> str:
    """A local account's level: its own and its groups'. 'none' when it does not exist."""
    u = local_user(cfg, username)
    if not u:
        return "none"
    n = u["username"].lower()
    groups = [g["role"] for g in cfg.get("local_groups", []) if n in {m.lower() for m in g.get("members", [])}]
    return best(u["role"], *groups)


def ldap_role(cfg: dict, username: str, in_group, allowed_group_ok: bool) -> tuple:
    """(level, why) for a directory user. `in_group(group)` says whether the user is
    in that group (DN or name); `allowed_group_ok` is the LDAP settings' allowed-group
    check (True when none is set). A user with an entry of their own, or in a group
    with an entry, gets that level even outside the allowed group."""
    n = str(username or "").lower()
    roles, why = [], []
    for u in cfg.get("ldap_users", []):
        if u["username"].lower() == n:
            roles.append(u["role"]); why.append("user " + u["username"])
    for g in cfg.get("ldap_groups", []):
        try:
            hit = in_group(g["group"])
        except Exception:
            hit = False
        if hit:
            roles.append(g["role"]); why.append("group " + g["group"])
    if roles:
        return best(*roles), ", ".join(why)
    if allowed_group_ok:
        return cfg.get("ldap_default_role", "read"), "directory default"
    return "none", "not in the allowed group"
