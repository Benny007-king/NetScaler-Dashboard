"""The helpdesk's view of one user: the few things that decide whether they can
work, each as ok / warning / problem with what to tell them.

The data comes in from app.py (NetScaler sessions and log events, the AD
account, Director, the EPA checks configured); this module only reads it and
measures the network path to the user.

    build(user, ns_sessions, ica, events, history, ad, director_report, epa_checks, ping=True,
          epa_attempts=epa.attempts(...), epa_logging=epa.logging_on(nitro)) -> dict
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time

import director as dr



# ------------------------------------------------------------------ measuring
def _checksum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ping(ip: str, count=3, timeout=1.0):
    """Median ICMP echo time in ms, or None (no answer, or ICMP not allowed here)."""
    times = []
    for kind in (socket.SOCK_RAW, socket.SOCK_DGRAM):
        try:
            sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError:
            continue
        try:
            sock.settimeout(timeout)
            ident = os.getpid() & 0xFFFF
            for seq in range(count):
                hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
                data = struct.pack("!d", time.time()) + b"nsd-ping"
                pkt = struct.pack("!BBHHH", 8, 0, _checksum(hdr + data), ident, seq) + data
                t0 = time.perf_counter()
                sock.sendto(pkt, (ip, 0))
                deadline = t0 + timeout
                while time.perf_counter() < deadline:
                    try:
                        buf, addr = sock.recvfrom(1024)
                    except socket.timeout:
                        break
                    if addr[0] != ip:
                        continue
                    icmp = buf[20:] if kind == socket.SOCK_RAW else buf
                    if len(icmp) >= 8 and icmp[0] == 0:
                        times.append((time.perf_counter() - t0) * 1000)
                        break
        except OSError:
            pass
        finally:
            sock.close()
        break
    if not times:
        return None
    times.sort()
    return round(times[len(times) // 2])


def tcp_time(ip: str, port: int, timeout=1.5):
    """TCP connect time in ms, or None."""
    try:
        t0 = time.perf_counter()
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return round((time.perf_counter() - t0) * 1000)
    except OSError:
        return None


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
        return a.version == 4 and a.is_global
    except ValueError:
        return False


# ------------------------------------------------------------------ the card
def check(cid, title, status, summary, advice="", detail=None):
    return {"id": cid, "title": title, "status": status, "summary": summary, "advice": advice, "detail": detail or {}}


def network_path(lat: dict, public_ip: str, vda_ip: str, do_ping=True) -> dict:
    """Where the delay is: the user's home network, the internet path, the data
    centre, or the desktop itself. Built from Director's latency samples and two
    measurements from the dashboard (it sits in the data centre)."""
    out = {"rtt": lat.get("rtt"), "segments": [], "verdict": "", "where": "", "measured": {}}
    internet = ping(public_ip) if (do_ping and public_ip and _public(public_ip)) else None
    dc_probe = None
    if do_ping and vda_ip:
        dc_probe = tcp_time(vda_ip, 2598) or tcp_time(vda_ip, 1494)
    out["measured"] = {"ping_user_router": internet, "dashboard_to_desktop": dc_probe, "public_ip": public_ip}
    rtt = lat.get("rtt")
    wan = lat.get("wan")
    dcl = lat.get("dc") if lat.get("dc") is not None else dc_probe
    net = lat.get("latency")
    if rtt is None and wan is None and net is None:
        out["verdict"] = "No latency data for this session yet."
        return out
    user_side = wan if wan is not None else (net if net is not None else None)
    if user_side is None and rtt is not None:
        user_side = max(0, rtt - (dcl or 0))
    segs = []
    if user_side is not None:
        if internet is not None and internet <= user_side:
            segs.append(("home", "User's home network / Wi-Fi", max(0, user_side - internet)))
            segs.append(("internet", "Internet (user's ISP to the company)", internet))
        else:
            segs.append(("internet", "User's connection (home network and internet)", user_side))
    if dcl is not None:
        segs.append(("dc", "Data centre (Gateway to desktop)", dcl))
    if rtt is not None:
        used = sum(v for _, _, v in segs)
        segs.append(("desktop", "Desktop / application response", max(0, rtt - used)))
    out["segments"] = [{"id": i, "label": l, "ms": round(v)} for i, l, v in segs]
    limits = {"home": 50, "internet": 120, "dc": 25, "desktop": 150}
    worst = max(segs, key=lambda x: x[2] - limits.get(x[0], 100), default=None)
    total = rtt if rtt is not None else sum(v for _, _, v in segs)
    out["total"] = round(total) if total is not None else None
    if worst and worst[2] > limits.get(worst[0], 100):
        out["where"] = worst[0]
        out["verdict"] = {
            "home": "Most of the delay is inside the user's home network - Wi-Fi far from the router, a busy home "
                    "connection, or a VPN on the computer.",
            "internet": "Most of the delay is on the internet between the user and the company - the user's internet "
                        "provider or a slow / mobile connection.",
            "dc": "The delay is inside the data centre, between the Gateway and the desktop - not on the user's side.",
            "desktop": "The network is fine; the desktop or the application is slow to respond (busy server or app).",
        }[worst[0]]
    else:
        out["verdict"] = "The connection is healthy end to end."
    return out


ADVICE = {
    "home": "Ask the user to move closer to the Wi-Fi router or use a network cable, pause big downloads or video "
            "calls at home, and turn off any personal VPN.",
    "internet": "Ask the user to restart their home router, or to try another connection (a phone hotspot) to "
                "see whether the problem is their internet provider.",
    "dc": "Not on the user's side - open a ticket for the network / system team with the session time.",
    "desktop": "Not on the user's side - open a ticket for the virtual apps team (the desktop or app is busy).",
}


def device(s) -> dict:
    """What the user connects with, from a Sessions row: connection type, the
    operating system, Workspace app or browser, and the user agent."""
    dt = (s or {}).get("detail") or {}
    out = {"connection": s.get("type") or "", "os": dt.get("client_os") or "", "access": dt.get("access_type") or "",
           "client_type": dt.get("client_type") or "", "user_agent": dt.get("user_agent") or ""}
    return {k: v for k, v in out.items() if v and v != "—"}


def build(user, ns_sessions, ica, events, history, ad, report, epa_checks, do_ping=True, epa_attempts=None,
          epa_logging=None) -> dict:
    now = time.time()
    checks = []
    tell = []
    u = str(user)
    # ---- account
    ad = ad or {}
    if ad.get("found"):
        if ad.get("locked"):
            checks.append(check("account", "Account", "bad", "The directory account is locked.",
                                "Unlock it in Active Directory (or wait for the lockout to end), then ask the user to sign in again."))
        elif ad.get("disabled"):
            checks.append(check("account", "Account", "bad", "The directory account is disabled.", "Escalate: the account is turned off."))
        elif ad.get("password_expired"):
            checks.append(check("account", "Account", "bad", "The password has expired.",
                                "The user must set a new password (a company computer, or the self-service reset)."))
        elif ad.get("password_days_left") is not None and ad["password_days_left"] <= 3:
            checks.append(check("account", "Account", "warn", f"The password expires in {ad['password_days_left']} day(s).",
                                "Remind the user to change it now."))
        else:
            checks.append(check("account", "Account", "ok", "The directory account is active."))
    nslock = [e for e in events if e.get("kind") == "lockout"]
    if ad.get("aaa_locked") or nslock:
        checks.append(check("gw_lock", "Gateway lockout", "bad", "The NetScaler locked the user out after failed sign-ins.",
                            "Unlock the user (button above), then ask them to sign in carefully."))
    # ---- sign-in
    fails = [e for e in events if e.get("kind") == "login_failed"]
    logins = [e for e in events if e.get("kind") in ("login", "vpn_login")]
    last_ok = max((e["ts"] for e in logins), default=None)
    last_fail = max((e["ts"] for e in fails), default=None)
    if fails and (not last_ok or last_fail > last_ok):
        reason = (fails[0].get("fields") or {}).get("failure_reason") or fails[0].get("message") or "wrong credentials"
        checks.append(check("signin", "Sign-in", "bad", f"The last sign-in failed ({len(fails)} failure(s) in 24 h): {reason[:120]}",
                            "Check the user name and password (Caps Lock, keyboard language) and the one-time code."))
    elif last_ok:
        checks.append(check("signin", "Sign-in", "ok", f"Signed in successfully {int((now - last_ok) // 60)} minutes ago."
                            if now - last_ok < 7200 else "Signed in successfully in the last 24 hours."))
    elif ns_sessions:
        checks.append(check("signin", "Sign-in", "ok", "Signed in - the user has a Gateway session now."))
    else:
        checks.append(check("signin", "Sign-in", "unknown", "No sign-in seen in the last 24 hours."))
    # ---- device check (EPA): the Gateway's own failure lines, exactly as logged
    att = list(epa_attempts or [])
    if att:
        a = att[0]
        missing = []
        for f in a["failed"]:
            for r in f.get("requires") or []:
                if r not in missing:
                    missing.append(r)
        failed = [f"{f['expression'] or 'a check'}: {f['result'] or 'failed'}" for f in a["failed"]] or [a.get("outcome") or "failed"]
        passed_after = last_ok and last_ok > a["when"]
        n = len(a["failed"])
        what = ("The computer failed the device check" + (f" (case ID {a['case_id']})" if a.get("case_id") else "") +
                (f": {n} checks failed." if n > 1 else f": {failed[0][:300]}."))
        if a.get("quarantined"):
            what += " The user was put in the quarantine group."
        if passed_after:
            checks.append(check("epa", "Device check", "warn", what + " A later sign-in succeeded.", "",
                                {"missing": missing, "attempts": att[:5], "case_id": a.get("case_id"), "when": a.get("when")}))
        else:
            checks.append(check("epa", "Device check", "bad", what,
                                ("Tell the user what the computer lacks: " + "; ".join(missing) + ". Then sign in again.") if missing else
                                "Tell the user exactly what failed (above); if it is not clear, escalate with the case ID.",
                                {"missing": missing, "attempts": att[:5], "case_id": a.get("case_id"), "when": a.get("when")}))
    elif epa_checks:
        note = ""
        if epa_logging is False:
            note = ("The Gateway does not log failed device checks - ask the NetScaler team to run "
                    "'set vpn parameter -clientSecurityLog ON' so the exact reason shows here.")
        checks.append(check("epa", "Device check", "ok" if logins else "unknown",
                            "No failed device check logged in the last 24 hours." if logins else "No device check result seen.",
                            detail={"requires": sorted({r for c in epa_checks for r in c.get("requires", [])}), "note": note}))
    # ---- Gateway session
    if ns_sessions:
        s = ns_sessions[0]
        dt = s.get("detail") or {}
        what = ", ".join(x for x in (dt.get("access_type") or dt.get("client_type") or s.get("type") or "",
                                     dt.get("client_os") or "") if x and x != "—")
        checks.append(check("gateway", "Gateway session", "ok", f"Connected through the Gateway{(' - ' + what) if what else ''}.",
                            detail={"public_ip": s.get("ip"), "gateway": s.get("gateway"), "since": s.get("start"),
                                    "device": device(s)}))
    else:
        last = history[0] if history else None
        if last:
            reason = last.get("end_reason") or (last.get("detail") or {}).get("end_reason") or ""
            checks.append(check("gateway", "Gateway session", "warn", "Not connected now" + (f" - the last session ended: {reason}" if reason else "") + ".",
                                "Ask the user to sign in again." if reason else "", {"device": device(last)}))
        else:
            checks.append(check("gateway", "Gateway session", "unknown", "No Gateway session now or in the last 24 hours."))
    # ---- Director: desktop, logon, failures, network
    netpath = None
    if report and report.get("found"):
        live = next((x for x in report["sessions"] if x["state"] in ("Active", "Connected", "Reconnecting")), None)
        any_s = live or (report["sessions"][0] if report["sessions"] else None)
        if any_s:
            m = any_s.get("machine") or {}
            conn = any_s.get("connection") or {}
            reg = dr.REGISTRATION.get(m.get("CurrentRegistrationState"), "")
            power = dr.POWER.get(m.get("CurrentPowerState"), "")
            if m and (m.get("IsInMaintenanceMode") or reg == "Unregistered" or m.get("FaultState") not in (None, 0, 1)):
                checks.append(check("desktop", "Desktop", "bad",
                                    f"{m.get('Name') or 'The desktop'}: " + ", ".join(x for x in (
                                        "in maintenance mode" if m.get("IsInMaintenanceMode") else "", reg.lower() if reg == "Unregistered" else "",
                                        dr.FAULT.get(m.get("FaultState"), "") if m.get("FaultState") not in (None, 0, 1) else "") if x) + ".",
                                    "Escalate to the virtual apps team with the machine name."))
            elif m:
                checks.append(check("desktop", "Desktop", "ok", f"{any_s['type']} session {any_s['state'].lower()} on {m.get('Name') or m.get('DnsName') or 'a desktop'}"
                                    f" ({reg.lower() or 'state unknown'}{', ' + power.lower() if power else ''}).",
                                    detail={"machine": m.get("Name"), "load": m.get("CurrentLoadIndexId")}))
            ver = str(conn.get("ClientVersion") or "")
            if ver:
                major = int(ver.split(".")[0]) if ver.split(".")[0].isdigit() else 0
                old = major and major < 22
                checks.append(check("client", "Citrix Workspace app", "warn" if old else "ok",
                                    f"Version {ver} on {conn.get('ClientPlatform') or 'the computer'} ({conn.get('ClientName') or 'device'}"
                                    f"{', LAN address ' + conn['ClientAddress'] if conn.get('ClientAddress') else ''}).",
                                    "Ask the user to update Citrix Workspace app." if old else ""))
            steps = dr.logon_steps(conn)
            total = sum(v for _, v in steps)
            if steps:
                slow = max(steps, key=lambda x: x[1])
                st = "bad" if total > 90 else "warn" if total > 45 else "ok"
                checks.append(check("logon", "Logon time", st, f"{round(total)} s to log on; the longest step: {slow[0]} ({slow[1]} s).",
                                    {"Profile load": "The user profile is large - ask the user to clean up the desktop / downloads, or escalate.",
                                     "Group policies": "Slow group policies - escalate to the system team.",
                                     "Logon scripts": "A slow logon script - escalate to the system team.",
                                     "Brokering": "Finding a desktop took long - escalate to the virtual apps team.",
                                     "Desktop start": "The desktop had to power on first - normal for the first logon of the day."}.get(slow[0], "")
                                    if st != "ok" else "", {"steps": steps}))
            if live:
                lat = dr.latency(live.get("metrics") or [])
                pub = (ns_sessions[0].get("ip") if ns_sessions else "") or ""
                vda = m.get("IPAddress") or (ica[0].get("destip") if ica else "")
                netpath = network_path(lat, pub, vda, do_ping)
                tot = netpath.get("total")
                st = "unknown" if tot is None else "ok" if tot < 150 else "warn" if tot < 300 else "bad"
                checks.append(check("network", "Network", st, netpath["verdict"] + (f" (round trip {tot} ms)" if tot is not None else ""),
                                    ADVICE.get(netpath.get("where"), "") if st in ("warn", "bad") else ""))
        fl = report.get("failures") or []
        if fl:
            f0 = fl[0]
            what, todo = dr.FAILURE.get(f0.get("ConnectionFailureEnumValue"), ("The launch failed", "Escalate to the virtual apps team."))
            checks.append(check("launch", "App / desktop launch", "bad" if not live else "warn",
                                f"{len(fl)} failed launch(es) in 24 h - the last: {what}.", todo,
                                {"failures": [{"when": x.get("FailureDate"), "what": dr.FAILURE.get(x.get("ConnectionFailureEnumValue"), ("Failure", ""))[0]} for x in fl[:5]]}))
    elif report is not None and not report.get("found"):
        checks.append(check("desktop", "Desktop", "unknown", "Director has no sessions for this user in the last 24 hours."))
    order = {"bad": 0, "warn": 1, "unknown": 2, "ok": 3}
    worst = min((order[c["status"]] for c in checks), default=3)
    tell = [c["advice"] for c in sorted(checks, key=lambda c: order[c["status"]]) if c["advice"] and c["status"] in ("bad", "warn")]
    return {"user": u, "status": ["bad", "warn", "unknown", "ok"][worst], "checks": checks, "network": netpath, "next_steps": tell,
            "online": bool(ns_sessions), "director": bool(report and report.get("found"))}
