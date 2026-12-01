"""NetScaler adapter for the security review: NITRO -> applications, and the CLI
that fixes a finding. Everything here is read-only on the appliance.

    data = read(nitro)                     # one parallel pass over NITRO
    apps = build_apps(data, exposure={})   # the vendor-neutral applications (posture/review.py)
    fix(finding, app)                      # CLI lines for a finding
"""
from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

VENDOR = "netscaler"

# (name, path, key)
_SOURCES = (
    ("version", "/config/nsversion", "nsversion"),
    ("lb", "/config/lbvserver", "lbvserver"),
    ("cs", "/config/csvserver", "csvserver"),
    ("vpn", "/config/vpnvserver", "vpnvserver"),
    ("aaa", "/config/authenticationvserver", "authenticationvserver"),
    ("ssl_vserver", "/config/sslvserver", "sslvserver"),
    ("ssl_profile", "/config/sslprofile", "sslprofile"),
    ("ssl_param", "/config/sslparameter", "sslparameter"),
    ("certkey", "/config/sslcertkey", "sslcertkey"),
    ("appfw_bind", "/config/appfwpolicy_binding?bulkbindings=yes", "appfwpolicy_binding"),
    ("bot_bind", "/config/botpolicy_binding?bulkbindings=yes", "botpolicy_binding"),
    ("responder", "/config/responderpolicy", "responderpolicy"),
    ("responder_bind", "/config/responderpolicy_binding?bulkbindings=yes", "responderpolicy_binding"),
    ("responder_action", "/config/responderaction", "responderaction"),
    ("rw_policy", "/config/rewritepolicy", "rewritepolicy"),
    ("rw_bind", "/config/rewritepolicy_binding?bulkbindings=yes", "rewritepolicy_binding"),
    ("rw_action", "/config/rewriteaction", "rewriteaction"),
    ("http_profile", "/config/nshttpprofile", "nshttpprofile"),
    ("service", "/config/service", "service"),
    ("servicegroup", "/config/servicegroup", "servicegroup"),
    ("ssl_service", "/config/sslservice", "sslservice"),
    ("ssl_servicegroup", "/config/sslservicegroup", "sslservicegroup"),
)
_SUITE_NAME = re.compile(r"^(TLS1(\.[0-3])?|SSL3|SSL2)-", re.I)
# Per virtual server: (name, path prefix, key, owner field)
_PER_VS = (
    ("cert_bind", "/config/sslvserver_sslcertkey_binding", "sslvserver_sslcertkey_binding", "vservername"),
    ("cipher_bind", "/config/sslvserver_sslcipher_binding", "sslvserver_sslcipher_binding", "vservername"),
)
_PER_LB = (
    ("svc_bind", "/config/lbvserver_service_binding", "lbvserver_service_binding", "name"),
    ("sg_bind", "/config/lbvserver_servicegroup_binding", "lbvserver_servicegroup_binding", "name"),
)
_PER_CS = (
    ("cs_pol_bind", "/config/csvserver_cspolicy_binding", "csvserver_cspolicy_binding", "name"),
    ("cs_lb_bind", "/config/csvserver_lbvserver_binding", "csvserver_lbvserver_binding", "name"),
)

_WEAK = re.compile(r"RC4|(^|[-_])3?DES|DES-CBC|EXP|NULL|MD5|ADH|AECDH|ANON|RC2|IDEA", re.I)
_SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
                     "x-content-type-options", "referrer-policy", "permissions-policy")


def _rows(d, key):
    v = (d or {}).get(key) if isinstance(d, dict) else None
    if isinstance(v, dict):
        return [v]
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _yes(v):
    return str(v).strip().upper() in ("ENABLED", "YES", "ON", "TRUE", "1")


def _err(e):
    try:
        from security import nitro_error
        return nitro_error(e)
    except Exception:
        return str(e)[:160]


def read(nitro, pool_size=8) -> dict:
    """Everything the review needs, read in parallel; a source that fails is left
    out and named in data['errors']."""
    data, errors = {}, {}

    def one(src):
        name, path, key = src
        try:
            return name, _rows(nitro._get(path, custom_timeout=8) or {}, key), None
        except Exception as e:
            msg = _err(e)
            # a feature that is not licensed or has nothing configured answers "not found"
            if name in ("bot_bind", "ssl_service", "ssl_servicegroup") and ("404" in msg or "344" in msg or "258" in msg):
                return name, [], None
            return name, None, msg

    with ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix="posture") as ex:
        for name, rows, err in ex.map(one, _SOURCES):
            if err is None:
                data[name] = rows
            else:
                errors[name] = err

        def per(objects, specs):
            jobs = [(spec, o) for spec in specs for o in objects]

            def get(job):
                (name, prefix, key, _owner), obj = job
                try:
                    return name, obj, _rows(nitro._get(f"{prefix}/{quote(obj, safe='')}", custom_timeout=8) or {}, key), None
                except Exception as e:
                    msg = _err(e)
                    # "no such binding" is just an empty list
                    if "344" in msg or "258" in msg or "404" in msg or "No such resource" in msg:
                        return name, obj, [], None
                    return name, obj, None, msg
            for name, obj, rows, err in ex.map(get, jobs):
                if err:
                    errors.setdefault(name, err)
                data.setdefault(name, {})[obj] = rows or []

        ssl_names = [str(v.get("vservername") or "") for v in data.get("ssl_vserver") or [] if v.get("vservername")]
        lb_names = [str(v.get("name")) for v in data.get("lb") or [] if v.get("name")]
        cs_names = [str(v.get("name")) for v in data.get("cs") or [] if v.get("name")]
        per(ssl_names[:300], _PER_VS)
        per(lb_names[:500], _PER_LB)
        per(cs_names[:200], _PER_CS)
        # Ciphers bound to the SSL profiles in use, then the members of every cipher group
        param = (data.get("ssl_param") or [{}])[0] if data.get("ssl_param") else {}
        profs = {str(v.get("sslprofile") or "") for v in data.get("ssl_vserver") or []}
        if _yes(param.get("defaultprofile")):
            profs.add("ns_default_ssl_profile_frontend")
        profs.discard("")
        per(sorted(profs)[:100], (("profile_cipher_bind", "/config/sslprofile_sslcipher_binding", "sslprofile_sslcipher_binding", "name"),))
        groups = set()
        for src in ("cipher_bind", "profile_cipher_bind"):
            for rows in (data.get(src) or {}).values():
                for r in rows:
                    nm = str(r.get("cipheraliasname") or r.get("ciphername") or "")
                    if nm and not _SUITE_NAME.match(nm):
                        groups.add(nm)
        per(sorted(groups)[:100], (("cipher_group", "/config/sslcipher_sslciphersuite_binding", "sslcipher_sslciphersuite_binding", "ciphergroupname"),))
    data["errors"] = errors
    return data


# ------------------------------------------------------------------ helpers
def _bindings(rows):
    try:
        from security import _bindings as b
        return b(rows)
    except Exception:
        return {}


def _by_target(bind_map, active_only=True):
    """{bind point name: [policy names]} plus 'Global' for global bindings."""
    out = {}
    for pol, binds in bind_map.items():
        for b in binds:
            if active_only and not b.get("active", True):
                continue
            to = "Global" if "global" in str(b.get("where", "")) else str(b.get("to") or "")
            out.setdefault(to, []).append(pol)
    return out


def _addressable(ip):
    ip = str(ip or "").strip()
    return bool(ip) and ip not in ("0.0.0.0", "::")


def _exposure_guess(kind, ip):
    if kind == "gateway":
        return "internet"
    try:
        a = ipaddress.ip_address(str(ip))
        return "internal" if (a.is_private or a.is_loopback or a.is_link_local) else "internet"
    except ValueError:
        return "internal"


def _cert_info(row):
    days = row.get("daystoexpiration")
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = None
    subj, iss = str(row.get("subject") or ""), str(row.get("issuer") or "")
    norm = lambda s: re.sub(r"\s+", "", s).lower()
    return {"name": str(row.get("certkey") or ""), "subject": subj, "issuer": iss, "days_left": days,
            "key_type": str(row.get("publickey") or ""), "key_bits": int(row.get("publickeysize") or 0) or None,
            "signature": str(row.get("signaturealg") or ""), "status": str(row.get("status") or ""),
            "self_signed": bool(subj) and norm(subj) == norm(iss)}


def build_apps(data: dict, exposure=None, scans=None, published=None) -> list:
    """The applications on this appliance. `exposure` = {app key: 'internet'|'internal'}
    set by the user; `scans` = {app key: last TLS test summary}."""
    exposure, scans, published = exposure or {}, scans or {}, set(published or [])
    ssl_vs = {str(v.get("vservername")): v for v in data.get("ssl_vserver") or []}
    profiles = {str(p.get("name")): p for p in data.get("ssl_profile") or []}
    ssl_param = (data.get("ssl_param") or [{}])[0] if data.get("ssl_param") else {}
    default_profile_on = _yes(ssl_param.get("defaultprofile"))
    certkeys = {str(c.get("certkey")): c for c in data.get("certkey") or []}
    waf_to = _by_target(_bindings(data.get("appfw_bind")))
    bot_to = _by_target(_bindings(data.get("bot_bind")))
    rs_to = _by_target(_bindings(data.get("responder_bind")))
    rw_to = _by_target(_bindings(data.get("rw_bind")))
    rs_pol = {str(p.get("name")): p for p in data.get("responder") or []}
    rs_act = {str(a.get("name")): a for a in data.get("responder_action") or []}
    rw_pol = {str(p.get("name")): p for p in data.get("rw_policy") or []}
    rw_act = {str(a.get("name")): a for a in data.get("rw_action") or []}
    http_prof = {str(p.get("name")): p for p in data.get("http_profile") or []}
    svc = {str(s.get("name")): s for s in data.get("service") or []}
    sgs = {str(s.get("servicegroupname")): s for s in data.get("servicegroup") or []}
    lb_by_name = {str(v.get("name")): v for v in data.get("lb") or []}

    def headers_for(name):
        out = set()
        for pol in rw_to.get(name, []) + rw_to.get("Global", []):
            act = rw_act.get(str((rw_pol.get(pol) or {}).get("action") or ""))
            if act and str(act.get("type", "")).lower() in ("insert_http_header", "replace_http_res", "insert_before_all") \
                    and str(act.get("target", "")).lower() in _SECURITY_HEADERS:
                out.add(str(act["target"]))
        return sorted(out)

    def redirects_https(name, vs):
        if str(vs.get("redirurl") or vs.get("redirecturl") or "").lower().startswith("https"):
            return True
        for pol in rs_to.get(name, []):
            act = rs_act.get(str((rs_pol.get(pol) or {}).get("action") or ""))
            if act and str(act.get("type", "")).lower() in ("redirect",) and "https" in str(act.get("target", "")).lower():
                return True
        return False

    def tls_for(name):
        v = ssl_vs.get(name)
        if v is None:
            return None
        prof = str(v.get("sslprofile") or "") or ("ns_default_ssl_profile_frontend" if default_profile_on else "")
        src = profiles.get(prof) if prof and prof in profiles else v
        protocols = {lbl: _yes(src.get(k)) for k, lbl in (("ssl3", "SSL 3.0"), ("tls1", "TLS 1.0"), ("tls11", "TLS 1.1"),
                                                          ("tls12", "TLS 1.2"), ("tls13", "TLS 1.3"))}
        src_rows = ((data.get("profile_cipher_bind") or {}).get(prof) if src is not v else None)
        if src_rows is None:
            src_rows = (data.get("cipher_bind") or {}).get(name, [])
        ciphers = [str(r.get("cipheraliasname") or r.get("ciphername") or "") for r in src_rows]
        ciphers = [c for c in ciphers if c]
        members, unread = [], []
        for c in ciphers:
            if _SUITE_NAME.match(c):
                members.append(c)
                continue
            rows = (data.get("cipher_group") or {}).get(c)
            got = [str(m.get("ciphername") or m.get("cipheraliasname") or "") for m in rows or []]
            got = [m for m in got if m]
            if got:
                members.extend(got)
            else:
                unread.append(c)
        certs = []
        for b in (data.get("cert_bind") or {}).get(name, []):
            ck = str(b.get("certkeyname") or "")
            info = _cert_info(certkeys.get(ck, {"certkey": ck}))
            info["ca"] = _yes(b.get("ca"))
            info["sni"] = _yes(b.get("snicert"))
            certs.append(info)
        try:
            maxage = int(src.get("maxage") or 0)
        except (TypeError, ValueError):
            maxage = 0
        return {"profile": prof if src is not v else "", "protocols": protocols, "ciphers": ciphers,
                "suites": list(dict.fromkeys(members)), "groups_unread": unread,
                "weak_ciphers": list(dict.fromkeys(c for c in ciphers + members if _WEAK.search(c))),
                "default_group": any(c.upper() == "DEFAULT" for c in ciphers), "hsts": _yes(src.get("hsts")),
                "hsts_max_age": maxage, "certs": certs, "sni": _yes(src.get("snienable")),
                "ocsp_stapling": _yes(src.get("ocspstapling")), "ersa": _yes(src.get("ersa")),
                "client_auth": _yes(src.get("clientauth"))}

    def http_profile_for(vs):
        pn = str(vs.get("httpprofilename") or "") or "nshttp_default_profile"
        p = http_prof.get(pn)
        if p is None:
            return None
        def flag(k):
            return None if k not in p else _yes(p.get(k))
        return {"name": pn, "drop_invalid": flag("dropinvalreqs"), "http09_invalid": flag("markhttp09inval"),
                "connect_invalid": flag("markconnreqinval")}

    def backend_for(name):
        total = up = plain = 0
        for b in (data.get("svc_bind") or {}).get(name, []):
            s = svc.get(str(b.get("servicename") or ""), {})
            total += 1
            up += str(b.get("curstate") or s.get("svrstate") or "").upper() == "UP"
            plain += str(b.get("servicetype") or s.get("servicetype") or "").upper() == "HTTP"
        for b in (data.get("sg_bind") or {}).get(name, []):
            g = sgs.get(str(b.get("servicegroupname") or ""), {})
            total += 1
            up += str(g.get("servicegroupeffectivestate") or b.get("curstate") or "").upper() == "UP"
            plain += str(g.get("servicetype") or b.get("servicetype") or "").upper() == "HTTP"
        return {"total": total, "up": up, "plain": plain} if total else None

    ssl_svc = {str(x.get("servicename")): x for x in data.get("ssl_service") or []}
    ssl_sg = {str(x.get("servicegroupname")): x for x in data.get("ssl_servicegroup") or []}

    def backend_tls_for(name):
        """Protocols the NetScaler allows towards SSL back ends of this server: {service: [old protocols]}."""
        out = {}
        for b in (data.get("svc_bind") or {}).get(name, []):
            sn = str(b.get("servicename") or "")
            x = ssl_svc.get(sn)
            if x:
                old = [lbl for k, lbl in (("ssl3", "SSL 3.0"), ("tls1", "TLS 1.0"), ("tls11", "TLS 1.1")) if _yes(x.get(k))]
                out[sn] = old
        for b in (data.get("sg_bind") or {}).get(name, []):
            sn = str(b.get("servicegroupname") or "")
            x = ssl_sg.get(sn)
            if x:
                old = [lbl for k, lbl in (("ssl3", "SSL 3.0"), ("tls1", "TLS 1.0"), ("tls11", "TLS 1.1")) if _yes(x.get(k))]
                out[sn] = old
        return out

    def cs_targets(name):
        t = []
        for b in (data.get("cs_pol_bind") or {}).get(name, []):
            if b.get("targetlbvserver"):
                t.append(str(b["targetlbvserver"]))
        for b in (data.get("cs_lb_bind") or {}).get(name, []):
            if b.get("lbvserver"):
                t.append(str(b["lbvserver"]))
        return sorted(set(t))

    apps = []

    def add(kind, vs):
        name = str(vs.get("name") or "")
        ip, port = str(vs.get("ipv46") or ""), vs.get("port")
        if not name or not _addressable(ip):
            return
        proto = str(vs.get("servicetype") or ("SSL" if kind == "gateway" else "")).upper()
        key = f"{kind}:{name}"
        tls = tls_for(name) if proto in ("SSL", "SSL_TCP", "DTLS") else None
        app = {
            "vendor": VENDOR, "key": key, "kind": kind, "name": name, "vip": ip, "port": port, "protocol": proto,
            "web": proto in ("HTTP", "SSL") or kind == "gateway", "tls": tls,
            "state": str(vs.get("curstate") or vs.get("state") or ""),
            "exposure": exposure.get(key) or ("internet" if key in published else _exposure_guess(kind, ip)),
            "exposure_set": key in exposure, "published": key in published,
            "waf": waf_to.get(name, []) + waf_to.get("Global", []), "bot": bot_to.get(name, []) + bot_to.get("Global", []),
            "headers": headers_for(name), "redirect_https": proto == "HTTP" and redirects_https(name, vs),
            "http_profile": http_profile_for(vs) if proto in ("HTTP", "SSL") else None,
            "backend": backend_for(name) if kind == "lb" else None,
            "scan": scans.get(key),
            # TLS that the NetScaler only passes on: SSL_BRIDGE, or plain TCP on an HTTPS port
            "passthrough": proto == "SSL_BRIDGE" or (proto in ("TCP", "ANY") and int(port or 0) in (443, 8443)),
            "backend_tls": backend_tls_for(name) if kind == "lb" else None,
        }
        if kind == "cs":
            behind = cs_targets(name)
            app["behind"] = behind
            if not app["waf"] and behind:
                with_waf = [b for b in behind if waf_to.get(b)]
                if with_waf and len(with_waf) == len(behind):
                    app["waf"] = ["(on every application behind it)"]
                elif with_waf:
                    app["waf_partial"] = [b for b in behind if not waf_to.get(b)]
            # an SSL CS with plain LB targets behind it
            total = plain = 0
            for b in behind:
                be = backend_for(b)
                if be:
                    total += be["total"]; plain += be["plain"]
            if total:
                app["backend"] = {"total": total, "up": total, "plain": plain}
        apps.append(app)

    for v in data.get("vpn") or []:
        add("gateway", v)
    for v in data.get("cs") or []:
        add("cs", v)
    for v in data.get("lb") or []:
        add("lb", v)
    for v in data.get("aaa") or []:
        add("aaa", v)
    return apps


def scan_targets(data) -> list:
    """Virtual servers that serve TLS and have an address: SSL, SSL_TCP, SSL_BRIDGE,
    and TCP on 443 / 8443. The Gateway is tested live; the others only from the
    configuration unless they are marked as published."""
    out = []
    for kind, src in (("gateway", "vpn"), ("cs", "cs"), ("lb", "lb"), ("aaa", "aaa")):
        for v in data.get(src) or []:
            proto = str(v.get("servicetype") or ("SSL" if kind == "gateway" else "")).upper()
            ip = str(v.get("ipv46") or "")
            port = int(v.get("port") or 443)
            tlsish = proto in ("SSL", "SSL_TCP", "SSL_BRIDGE") or (proto in ("TCP", "ANY") and port in (443, 8443))
            if tlsish and _addressable(ip) and v.get("name"):
                out.append({"key": f"{kind}:{v['name']}", "kind": kind, "name": str(v["name"]), "ip": ip,
                            "port": port, "protocol": proto, "state": str(v.get("curstate") or "")})
    return out


# ------------------------------------------------------------------ TLS from the configuration
def ns_suite(name: str) -> dict:
    """A NetScaler cipher name (TLS1.2-ECDHE-RSA-AES256-GCM-SHA384, SSL3-DES-CBC3-SHA, ...)
    described like tls_scan.suite_info."""
    up = name.upper()
    tls13 = up.startswith("TLS1.3")
    anon = bool(re.search(r"(^|-)(ADH|AECDH)|ANON", up))
    kx = "ECDHE" if (tls13 or "ECDHE" in up) else "DHE" if re.search(r"(^|-)(DHE|EDH)-", up) else ("anon" if anon else "RSA")
    export = "EXP" in up
    rc4 = "RC4" in up
    if "NULL" in up:
        bits = 0
    elif export:
        bits = 40
    elif "DES-CBC3" in up or "3DES" in up:
        bits = 112
    elif "DES" in up:
        bits = 56
    elif "256" in up or "CHACHA" in up:
        bits = 256
    else:
        bits = 128
    aead = tls13 or any(x in up for x in ("GCM", "CCM", "CHACHA20-POLY1305"))
    fs = kx in ("ECDHE", "DHE")
    block64 = any(x in up for x in ("DES", "IDEA", "RC2"))
    insecure = bits < 112 or export or anon or rc4 or (up.endswith("MD5") and not aead)
    weak = not insecure and (block64 or not fs or not aead)
    return {"code": "", "name": name, "kx": kx, "auth": "", "bits": bits, "fs": fs, "aead": aead, "export": export,
            "rc4": rc4, "block64": block64, "strength": "insecure" if insecure else ("weak" if weak else "strong")}


def _sig_short(sig):
    s = (sig or "").lower()
    return "sha1" if "sha1" in s else "md5" if "md5" in s else "sha512" if "sha512" in s else \
        "sha384" if "sha384" in s else "sha256" if "sha256" in s else s


def config_tls(app, data) -> dict:
    """The TLS test's result made from the configuration of one application
    (no connection is made): graded like the live test, plus what only the
    configuration shows."""
    from posture import tls_scan
    t = app.get("tls") or {}
    res = {"mode": "config", "reachable": True, "target": {"ip": app.get("vip"), "port": app.get("port"), "sni": ""},
           "protocols": [], "ciphers": {}, "server_order": {}, "kx": {}, "features": {}, "cert": None, "chain": [],
           "trust": {}, "http": {}, "settings": {}, "backend": {}, "grade": "-", "score": {}, "caps": [], "findings": []}
    extra = []
    proto = str(app.get("protocol") or "").upper()
    if app.get("passthrough"):
        what = "an SSL bridge" if proto == "SSL_BRIDGE" else f"plain {proto} on port {app.get('port')}"
        extra.append(tls_scan._finding(
            "tls.passthrough", "medium" if app.get("exposure") == "internet" else "low",
            f"TLS passes through the NetScaler untouched ({proto})",
            f"This is {what}: TLS ends on the back-end servers. The NetScaler cannot choose the TLS versions, ciphers "
            "or certificate, add HSTS, or inspect requests - no Web App Firewall, bot, responder or rewrite policy can "
            "work. Terminate TLS on the NetScaler (an SSL virtual server; SSL services keep the back end encrypted). "
            "Until then only the live test shows what clients get - add it to the live test if it is published."))
        res["findings"] = extra
        res["grade"] = "?"
        res["note"] = "The TLS a client gets here comes from the back-end servers, so the configuration cannot grade it."
        return res
    p = t.get("protocols") or {}
    for v in (tls_scan.TLS13, tls_scan.TLS12, tls_scan.TLS11, tls_scan.TLS10, tls_scan.SSL3):
        n = tls_scan.PROTO_NAMES[v]
        res["protocols"].append({"name": n, "supported": bool(p.get(n))})
    suites = [ns_suite(c) for c in t.get("suites") or []]
    if suites:
        res["ciphers"]["Configured"] = suites
    certs = [c for c in t.get("certs") or [] if not c.get("ca")]
    if certs:
        c = certs[0]
        kt = (c.get("key_type") or "").upper()
        res["cert"] = {"subject": c.get("subject"), "issuer": c.get("issuer"), "name": c.get("name"),
                       "days_left": c.get("days_left") if c.get("days_left") is not None else 9999,
                       "not_after": "", "not_yet_valid": False, "san": [],
                       "key": {"type": "EC" if kt.startswith("EC") else ("RSA" if kt.startswith("RSA") else kt),
                               "bits": c.get("key_bits") or 0},
                       "signature": _sig_short(c.get("signature")), "self_signed": bool(c.get("self_signed"))}
    res["certs"] = certs
    if app.get("web"):
        res["http"] = {"hsts": {"present": bool(t.get("hsts")), "max_age": t.get("hsts_max_age") or 0}}
    g = tls_scan.grade(res, mode="config")
    res.update(g)
    param = (data.get("ssl_param") or [{}])[0] if data.get("ssl_param") else {}
    reneg = str(param.get("denysslreneg") or "").upper()
    res["settings"] = {"profile": t.get("profile") or "", "sni": t.get("sni"), "ocsp_stapling": t.get("ocsp_stapling"),
                       "client_auth": t.get("client_auth"), "deny_renegotiation": reneg,
                       "groups_unread": t.get("groups_unread") or [], "bound": t.get("ciphers") or []}
    if reneg in ("NO", ""):
        extra.append(tls_scan._finding("tls.reneg_client", "medium", "Clients may renegotiate TLS",
                                       "set ssl parameter -denySSLReneg is NO: a client can renegotiate as often as it "
                                       "likes, a cheap way to load the appliance."))
    if not t.get("ocsp_stapling"):
        extra.append(tls_scan._finding("tls.ocsp", "info", "OCSP stapling is off",
                                       "Clients check revocation themselves - slower first connections."))
    if t.get("groups_unread"):
        extra.append(tls_scan._finding("cipher.unread", "info", "Cipher group not read",
                                       "Members of " + ", ".join(t["groups_unread"]) + " could not be read (the NITRO "
                                       "user may lack the right); the cipher grade leaves them out."))
    bt = app.get("backend_tls") or {}
    old_be = {k: v for k, v in bt.items() if v}
    if old_be:
        extra.append(tls_scan._finding("backend.old_tls", "low", "Old TLS versions allowed towards the back end",
                                       "; ".join(f"{k}: {', '.join(v)}" for k, v in old_be.items())))
    be = app.get("backend") or {}
    res["backend"] = {"total": be.get("total", 0), "plain": be.get("plain", 0), "ssl_services": bt}
    if be.get("plain") and app.get("web"):
        extra.append(tls_scan._finding("backend.plain", "low", "Decrypted traffic goes on to the back end in clear text",
                                       f"{be['plain']} of {be['total']} back-end services use plain HTTP."))
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    res["findings"] = sorted(res["findings"] + extra, key=lambda f: sev.get(f["severity"], 9))
    res["note"] = "Read from the NetScaler configuration - no connection was made to the virtual server."
    return res


def sni_guess(data, name) -> str:
    """A host name for SNI: the first non-wildcard name of the server certificate."""
    certkeys = {str(c.get("certkey")): c for c in data.get("certkey") or []}
    for b in (data.get("cert_bind") or {}).get(name, []):
        if _yes(b.get("ca")):
            continue
        c = certkeys.get(str(b.get("certkeyname") or ""), {})
        for part in str(c.get("subject") or "").split(","):
            k, _, v = part.strip().partition("=")
            if k.strip().upper() == "CN" and v.strip() and "*" not in v:
                return v.strip()
    return ""


# ------------------------------------------------------------------ fixes
STRONG_GROUP = ("add ssl cipher Strong_Ciphers\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.3-AES256-GCM-SHA384\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.3-AES128-GCM-SHA256\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.3-CHACHA20-POLY1305-SHA256\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.2-ECDHE-RSA-AES256-GCM-SHA384\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.2-ECDHE-RSA-AES128-GCM-SHA256\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.2-ECDHE-ECDSA-AES256-GCM-SHA384\n"
                "bind ssl cipher Strong_Ciphers -cipherName TLS1.2-ECDHE-ECDSA-AES128-GCM-SHA256")


def _vs_cmd(app):
    return {"lb": "lb vserver", "cs": "cs vserver", "gateway": "vpn vserver", "aaa": "authentication vserver"}[app["kind"]]


def _ssl_target(app):
    prof = (app.get("tls") or {}).get("profile")
    return (f"set ssl profile {prof}", f"ssl profile {prof}") if prof else \
        (f"set ssl vserver {app['name']}", f"ssl vserver {app['name']}")


def fix(f, app) -> list:
    """CLI lines that fix finding `f` on `app` (placeholders in <angle brackets>)."""
    r, n = f["rule"], app["name"]
    setter, bindto = _ssl_target(app)
    if r in ("tls.ssl3", "tls.old", "tls.no12", "tls.no13"):
        return [f"{setter} -ssl3 DISABLED -tls1 DISABLED -tls11 DISABLED -tls12 ENABLED -tls13 ENABLED"]
    if r in ("tls.weak_ciphers", "tls.default_ciphers"):
        lines = [STRONG_GROUP]
        for c in (app.get("tls") or {}).get("ciphers") or []:
            lines.append(f"unbind {bindto} -cipherName {c}")
        lines.append(f"bind {bindto} -cipherName Strong_Ciphers")
        return lines
    if r in ("tls.hsts", "tls.hsts_short"):
        return [f"{setter} -HSTS ENABLED -maxage 31536000 -IncludeSubdomains YES"]
    if r in ("cert.expired", "cert.expiring", "cert.weak_key", "cert.weak_sig"):
        ck = (f.get("evidence") or ["<certkey>"])[0]
        return [f"update ssl certKey {ck} -cert <new-certificate.pem> -key <new-key.pem>"]
    if r == "cert.self_signed":
        ck = (f.get("evidence") or ["<certkey>"])[0]
        return ["add ssl certKey <ca-signed-certkey> -cert <certificate.pem> -key <key.pem>",
                f"unbind ssl vserver {n} -certkeyName {ck}",
                f"bind ssl vserver {n} -certkeyName <ca-signed-certkey>"]
    if r == "cert.none":
        return [f"bind ssl vserver {n} -certkeyName <certkey>"]
    if r == "http.cleartext":
        return ["add responder action Redirect_To_HTTPS_Action redirect "
                "'\"https://\" + HTTP.REQ.HOSTNAME.HTTP_URL_SAFE + HTTP.REQ.URL.PATH_AND_QUERY.HTTP_URL_SAFE' "
                "-responseStatusCode 301",
                "add responder policy Redirect_To_HTTPS_Policy true Redirect_To_HTTPS_Action",
                f"bind {_vs_cmd(app)} {n} -policyName Redirect_To_HTTPS_Policy -priority 100 -gotoPriorityExpression END -type REQUEST",
                "# and serve the application on an SSL virtual server on port 443"]
    if r in ("web.no_waf", "web.waf_partial"):
        return [f"add appfw profile {n}_WAF_Profile -defaults basic",
                f"add appfw policy {n}_WAF_Policy true {n}_WAF_Profile",
                f"bind {_vs_cmd(app)} {n} -policyName {n}_WAF_Policy -priority 100 -gotoPriorityExpression END -type REQUEST",
                "# the profile starts in learning mode: review the learned rules before blocking"]
    if r == "web.headers":
        return ['add rewrite action Insert_XFO_Action insert_http_header X-Frame-Options "\\"SAMEORIGIN\\""',
                'add rewrite action Insert_XCTO_Action insert_http_header X-Content-Type-Options "\\"nosniff\\""',
                "add rewrite policy Insert_XFO_Policy true Insert_XFO_Action",
                "add rewrite policy Insert_XCTO_Policy true Insert_XCTO_Action",
                f"bind {_vs_cmd(app)} {n} -policyName Insert_XFO_Policy -priority 100 -gotoPriorityExpression NEXT -type RESPONSE",
                f"bind {_vs_cmd(app)} {n} -policyName Insert_XCTO_Policy -priority 110 -gotoPriorityExpression END -type RESPONSE"]
    if r == "web.http_profile":
        hp = (app.get("http_profile") or {}).get("name") or "nshttp_default_profile"
        return [f"set ns httpProfile {hp} -dropInvalReqs ENABLED -markHttp09Inval ENABLED -markConnReqInval ENABLED"]
    if r == "web.no_bot":
        return [f"add bot profile {n}_Bot_Profile -signature nsbotsignatures",
                f"add bot policy {n}_Bot_Policy -rule true -profileName {n}_Bot_Profile",
                f"bind {_vs_cmd(app)} {n} -policyName {n}_Bot_Policy -priority 100 -type REQUEST"]
    if r == "tls.passthrough":
        return [f"add lb vserver {n}_SSL SSL <vip> 443 -persistenceType <as before> -lbMethod <as before>",
                f"bind ssl vserver {n}_SSL -certkeyName <certkey>",
                "add service <server>_SSL <server> SSL 443   # SSL services keep the back end encrypted",
                f"bind lb vserver {n}_SSL <server>_SSL",
                f"{'set ssl vserver ' + n + '_SSL'} -ssl3 DISABLED -tls1 DISABLED -tls11 DISABLED -tls12 ENABLED -tls13 ENABLED",
                f"# move the address over: disable {n}, give {n}_SSL its address, then remove {n}"]
    if r == "backend.old_tls":
        return [f"set ssl service <service> -ssl3 DISABLED -tls1 DISABLED -tls11 DISABLED -tls12 ENABLED",
                "set ssl serviceGroup <service group> -ssl3 DISABLED -tls1 DISABLED -tls11 DISABLED -tls12 ENABLED"]
    if r == "backend.plain":
        return ["add service <name>_SSL <server> SSL 443   # or set the service group's type to SSL"]
    return []


_SCAN_RULE = {"cipher.export": "tls.weak_ciphers", "cipher.null_anon": "tls.weak_ciphers", "cipher.rc4": "tls.weak_ciphers",
              "cipher.3des": "tls.weak_ciphers", "cipher.no_fs": "tls.weak_ciphers", "cipher.some_no_fs": "tls.weak_ciphers",
              "cipher.no_aead": "tls.weak_ciphers", "cipher.cbc": "tls.weak_ciphers", "cipher.client_order": "tls.weak_ciphers",
              "http.hsts": "tls.hsts", "http.hsts_short": "tls.hsts", "cert.key_weak": "cert.weak_key",
              "cert.sig_weak": "cert.weak_sig", "cert.untrusted": "cert.self_signed", "cert.name": "cert.self_signed",
              "http.headers": "web.headers"}


def scan_fix(f, app) -> list:
    """CLI lines for a TLS test finding on `app` (an application from build_apps)."""
    if not app:
        return []
    fid, n = f.get("id", ""), app["name"]
    setter, _ = _ssl_target(app)
    certs = [c.get("name") for c in (app.get("tls") or {}).get("certs") or [] if not c.get("ca") and c.get("name")]
    if fid in ("tls.reneg", "tls.reneg_client"):
        return ["set ssl parameter -denySSLReneg NONSECURE"]
    if fid in ("tls.passthrough", "backend.old_tls", "backend.plain"):
        return fix({"rule": fid, "evidence": []}, app)
    if fid == "kx.dh_weak":
        return [f"set ssl vserver {n} -dh ENABLED -dhFile /nsconfig/ssl/dh2048.key   # create it: create ssl dhParam /nsconfig/ssl/dh2048.key 2048 -gen 2",
                "# or unbind the DHE suites and keep ECDHE only"]
    if fid == "tls.ocsp":
        ck = certs[0] if certs else "<certkey>"
        return ["add ssl ocspResponder <CA>_OCSP -url \"<http://ocsp.your-ca.example>\"",
                f"bind ssl certKey {ck} -ocspResponder <CA>_OCSP -priority 10",
                f"{setter} -ocspStapling ENABLED"]
    if fid in ("tls.fallback", "tls.compression"):
        return ["# fixed in current NetScaler builds - upgrade the firmware"]
    rule = _SCAN_RULE.get(fid, fid)
    ev = certs[:1] if rule.startswith("cert.") else []
    return fix({"rule": rule, "evidence": ev}, app)
