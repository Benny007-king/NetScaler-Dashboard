# Changelog

Versioning: **major.minor.patch**, starting at `1.0.0`.
- **Patch** (small change / fix): bump the last digit — e.g. `1.0.0 → 1.0.1`.
- **Minor** (significant change / new feature): bump the middle digit and reset patch — e.g. `1.0.0 → 1.1.0`.

Each release is tagged in git as `vX.Y.Z`.

## 1.33.0
**Proxmox VE**
- The appliance runs on Proxmox VE 8.2 and later: put the OVA on a storage with
  the *Import* content type and import it (or `qm importovf` on older versions).
- The QEMU guest agent is in the image. With **Options → QEMU Guest Agent**
  turned on, Proxmox shows the appliance's address, shuts it down cleanly and
  freezes its file systems for consistent backups. It starts only when the VM
  has the agent's channel, so nothing changes on VMware, Nutanix or VirtualBox.
- The agent may not run commands, open files, or change passwords or SSH keys
  (`/etc/qemu/qemu-ga.conf`): the appliance is still managed only from its
  console menu and the dashboard.
- The initramfs is checked for the VirtIO SCSI / block drivers and the LSI
  53C895A driver Proxmox gives an imported OVA, as it already was for VMware's.
- The release test boots the new OVA on Proxmox-style hardware (VirtIO SCSI,
  VirtIO network, the agent's channel) and asks the agent for the address and
  the OS, and checks it refuses to run a command or open a file. The upgrade
  test still boots the previous release on SATA and E1000.
- An appliance upgraded with the `.nsu` gets the agent's settings but not the
  agent itself (no packages are installed by an upgrade); deploy the 1.33.0 OVA
  for it.

## 1.32.1
**Failed nFactor device checks (an EPA factor, e.g. LDAP and then EPA)**
- nFactor EPA does not write `CLISEC_*` lines: it writes generic
  `SSLVPN Message` lines at the DEBUG level, whatever `clientSecurityLog` says -
  `[Client IP:Port - <ip>:<port>] - User: dana - Client_security_expression "..."
  -Client_security_check Fail`, and the result handed to the EPA plug-in,
  `{"epaMessage":"Case ID : a7c95","type":"Failed"}`. They were not recognised
  and were dropped, so a failed check showed nowhere. They are now a
  *Device check (EPA)* row with the user, the check that failed and the Case ID,
  and the user card finds them by the user or by the Case ID.
- The Case ID nFactor shows the user is hexadecimal (`a7c95`): accepted.
- The "client security log is off" notice is shown only for classic checks
  (pre-authentication and session policies); for nFactor EPA the Sessions tab
  says instead when the syslog action pointing here does not send DEBUG lines
  (`set audit syslogAction <name> -logLevel ALL`).
- **Security tab → Activity** lists the recent Gateway / sign-in lines
  (SSLVPN, AAA, AAATM) the dashboard does not recognise, so a log format nobody
  has seen yet is visible instead of silently dropped.

## 1.32.0
**Failed device checks after the sign-in (post-authentication EPA)**
- A post-authentication check names the user in its log lines (`User dana: -` on
  the scan, `User: dana -` on the verdict). The name was stored with the colon,
  so the user card did not find the failure under the user's name; the stored
  lines are read again at start-up.
- The verdict line ("Failed - User not allowed to login") was also listed as a
  failed sign-in of a user called "not" (or "dana:") from the audit log. It is
  only the device-check row now, and such rows stored earlier are not shown.
- A session in an EPA quarantine group (nFactor EPA action, or a session
  policy's client security group) says the device check failed and that it has
  only that group's access.
- The Sessions tab says when nothing can show a failed attempt: no syslog from
  the NetScaler in the last hour (and which senders were refused), or device
  checks configured while the Gateway does not log their failures
  (`set vpn parameter -clientSecurityLog ON`).

**Logs from a NetScaler configured by host name**
- Syslog was accepted only from a node's address as typed in Settings; a node
  given by host name had all its log lines refused. The name's addresses count
  now.

**Appliance DNS: Active Directory `.local` names**
- systemd-resolved sends names ending in `.local` (`ddc01.lab.local`) to the DNS
  servers only when the network link routes that domain to them, so they did
  not resolve. Both the DHCP and the static network file now route `.local` to
  the DNS servers, and DHCP's domain becomes the search domain.
- **Settings → Network & DNS → Look up a name**: resolves a name the way the
  dashboard does and shows the addresses or why it failed, and which DNS
  servers were asked.

## 1.31.1
**Citrix Director through OData v3**
- A Controller whose `Get-MonitorServiceInstance` lists only OData v1-v3 (no v4)
  works now: give `http://<controller>/Citrix/Monitor/OData/v3/Data`. The v3
  service's own way of writing things is handled - `guid'...'` and
  `datetime'...'` in filters, verbose JSON, `/Date(...)/` times, paging links.
- The address as `Get-MonitorServiceInstance` prints it (without `/Data`) is
  accepted; a 404 says where to find the right address (usually `http://`, not
  `https://`, unless TLS was set up on the Controller).

**Appliance**
- The console login screen could keep saying "no network address yet" after the
  appliance got its address, when the lease arrived just as the screen was first
  drawn. It now listens before drawing and checks again every 15 seconds.

## 1.31.0
**Sessions fixed; the exact reason a device check (EPA) failed; an app review**
- **Fixed: new sessions were missing, and sessions lost their OS, user agent and
  connection type.** 1.30.0 read a Gateway LOGIN / LOGOUT line as an EPA failure
  whenever its group list held a group such as `EPA-Failed` or `Quarantine`; that
  session's start, client type (ICA / clientless / full VPN) and user agent were
  lost. Only the Gateway's real EPA lines are EPA events now, and every line
  stored as one is read again on start-up: the missing sessions come back.
- **The exact reason a device check failed**, from the Gateway's own log
  (`set vpn parameter -clientSecurityLog ON`): each failed scan
  (`CLISEC_EXP_EVAL`) with the check as configured and its result as logged
  (e.g. `FAILED(3) on the client machine`), the Gateway's verdict
  (`CLISEC_CHECK`, e.g. *Failed - User not allowed to login*), nFactor EPA denials
  and quarantine - grouped per attempt by its **case ID**, with what the computer
  needs in plain words. The Sessions tab lists each failed attempt as a *Device
  check (EPA)* row; the user card shows the attempts with their log lines.
- **The case ID from the EPA error page**: type it in *Troubleshoot a user*. The
  EPA lines carry no user name (the check runs before the sign-in), so the user
  is the one who signed in from the same address within an hour - and the card
  says so. The card tells when the Gateway does not log failed checks at all.
- **OS, client and user agent** are back on the user card (the Gateway tile and
  the recent sessions), and a session the dashboard knows only from the
  NetScaler gets them from its sign-in line up to 12 hours earlier, or from the
  Gateway's own user agent. The connection type says **Workspace app** or **Web
  browser** where the client is known (new filters too).
- **Sessions recorded in the background** every minute (`SESSION_POLL_SECS`,
  0 turns it off): a session that starts and ends while nobody has the Sessions
  tab open is in the history, and the tab refreshes itself every 30 seconds
  (not while a row is open). A session read through both nodes of a pair is
  shown once.
- **App review fixes**: the user card's *Unlock* went to the default instance
  when several are configured; an AD account whose lockout had already expired
  showed as locked; a password expiry given as a date was ignored; dead code
  removed.

## 1.30.0
**Roles by team; a helpdesk user card with Citrix Director and EPA details**
- **Four roles instead of levels**, each opening its own tabs (everyone switches
  between instances):
  - *Helpdesk* - Sessions (with the new user card) and Unlock User;
  - *System team* - All Instances, Overview, Applications, Failover,
    Certificates, the hardening checklist (policies, settings, management &
    platform) - and the **Settings** (only the System team and the built-in admin);
  - *Security team* - Sessions and the whole Security tab;
  - *CISO* - the Security review only.
  A user's own roles and their groups' add up. Every API call is checked against
  the roles on the server; an API outside the table needs the System team. The
  built-in admin sees and does everything, and has no password link in the
  header (it is in Settings). Levels from 1.29.0 carry over: owner -> every
  role, write -> Helpdesk + Security + CISO, read -> CISO. "Local Admin" on the
  login page is now "Local account".
- **Troubleshoot a user** (Sessions tab): type a user name and see, as ok /
  warning / problem with what to tell the user: the AD account (locked,
  disabled, password expired or about to), a NetScaler lockout (with an Unlock
  button), the last sign-in and why it failed, the **device check (EPA)** - and
  what the computer lacks - the Gateway session, the desktop (registered,
  maintenance, faults), the Workspace app version, the logon time with its
  slowest step, failed launches with their reason, and **where the network is
  slow**: the user's home network / Wi-Fi, the internet path, the data centre or
  the desktop itself - drawn as one bar. A short "What to do" list leads the card.
- **Citrix Director** (Settings -> Citrix Director, on premises with NTLM or
  Citrix Cloud with an API client): the Monitor Service OData API, read-only -
  sessions, connections (logon steps, client version and LAN address), machines,
  ICA round trip with WAN / data-centre latency, connection failures. The
  dashboard adds its own ping to the user's public address (home router) and a
  TCP check to the desktop, to split the delay between home and internet.
- **EPA failures from the log**: client security / EPA failure lines (classic
  CLISEC checks and nFactor EPA) become *Device check (EPA) failed* events, and
  the expressions are put in plain words (antivirus with real-time protection,
  firewall, disk encryption, Windows updates, domain membership, device
  certificate, OS version, registry, process, file, service). The EPA checks
  configured on the appliance (nFactor EPA actions, pre-authentication policies,
  session-policy client security) fill in what a log line does not say.

## 1.29.0
**Permission levels and accounts; DNS from the dashboard; a cleaner CISO report**
- **Permission levels**: *Read only* (every tab and export, changes nothing),
  *Write* (also unlocks AAA users, marks checklist items, accepts risks and sets
  exposure in the review, runs TLS tests) and *Owner* (also every setting, and
  the accounts). Enforced on the server for every request; the page hides what a
  level cannot do, and the header shows who is signed in at which level.
- **Settings -> Users & permissions**: local users (own password, can change it
  themselves), local groups, AD / LDAP users and AD / LDAP groups (a DN - nested
  membership on AD - or a group name), each with a level; a user gets the highest
  of their own and their groups'. Directory users with no entry get a default
  level (or *No access*). The built-in admin is always an owner. A dashboard that
  already used LDAP keeps its directory users' full access until a default is
  chosen. Kept in `access.json` and copied to an external database.
- **Settings -> Network & DNS**: the appliance's DNS servers (up to three, IPv4
  or IPv6), applied by a host agent (`ns-dns`) as a systemd-networkd drop-in over
  DHCP's and the console's; the dashboard restarts to use them. Clearing them
  gives DHCP's or the console's servers back.
- **TLS test - external address**: save the address clients reach a virtual
  server at, with its host name (like a DNS A record). *Connect to: the external
  address* tests it there with the host name as SNI, without asking DNS.
- **Fixed: LDAP Encryption "None" switched to StartTLS on Test Connection.** The
  test now only says that StartTLS works, with a button to use it.
- **CISO report (PDF) redone**: a cover with the grade, risk and severity tiles,
  an executive summary and key messages; *Posture at a glance* with four charts
  (findings by severity and by area, applications by grade, the weakest
  applications); a **remediation plan** - the same fix on several applications is
  one action, in windows of 7, 30 and 90 days, each with why it matters, what to
  do and the commands; the applications; findings and fixes per application; the
  Gateway and management plane; accepted risks; how the score is made.

## 1.28.0
**TLS test: the Gateway live, load balancing from the configuration**
- **Fixed: the Gateway test said "the address answers but no TLS handshake
  succeeded".** The test's hand-built ClientHello now looks like a real client's:
  the renegotiation signal is sent once (the extension, not also the SCSV - some
  TLS stacks refuse a hello with both), TLS 1.3 offers x25519 and a real P-256 key
  share, and the hello is padded past 512 bytes (RFC 7685). If the server still
  does not answer them, the test falls back to the dashboard's own OpenSSL
  (protocols, suites, certificate - noted on the result), and when nothing works
  it shows why per protocol (the alert, a reset, no answer) with what to try: the
  host name for SNI, or connecting by DNS.
- **Connect to**: the virtual server's address from the NetScaler configuration
  (as before), or **the host name's address (DNS)** - for a Gateway published
  through NAT, where the internal VIP is not what clients reach. The host name is
  always sent as SNI.
- **Load balancing and content switching are assessed from the NetScaler
  configuration**, not connected to: TLS versions, the cipher suites bound to the
  virtual server or its SSL profile (cipher groups opened up), the certificates
  (expiry, key, signature, self-signed), HSTS, OCSP stapling, renegotiation, old
  TLS towards SSL back ends, clear-text back ends - graded like the live test, with
  the commands for each finding; PDF export. The Gateway has this view too.
- **SSL_BRIDGE** (and plain TCP on 443): named as TLS that passes through the
  NetScaler untouched - no control of versions, ciphers or certificate, no HSTS, no
  WAF, bot, responder or rewrite - with the move to SSL termination (SSL virtual
  server, SSL services to keep the back end encrypted) and its commands. Also in
  the security review.
- **Add to the live test (published)**: a load balancing or content switching
  server that is published to clients can be added from its configuration view;
  it is then tested live like the Gateway and counts as internet-facing in the
  review. Only the Gateway and servers added this way are ever connected to.
- The security review reads ciphers from the SSL profile when one applies (it
  read the virtual server's own bindings before) and opens cipher groups up.

## 1.27.0
**TLS test and security review; LDAP over StartTLS; Settings and Security laid out in sections**
- **LDAP: "automatic bind not successful - strongerAuthRequired" fixed.** Active
  Directory with *LDAP server signing requirements = Require signing* (the default
  on current Windows Server) refuses a password sent over plain LDAP. Settings ->
  LDAP has an **Encryption** choice - None, **StartTLS** (389, the same connection
  encrypted) or **LDAPS** (636) - with optional verification of the domain
  controller's certificate (public CAs or a pasted CA). **Test Connection** says
  what to change, and when the directory refuses a plain bind it tries StartTLS on
  the same port and selects it when that works. Sign-in uses the same setting.
  Settings saved by an earlier version keep working (SSL on = LDAPS).
- **Settings** is one section at a time with a menu on the left - General,
  NetScaler instances, LDAP / Active Directory, Database, TLS certificate, Software
  & upgrade - instead of one long scrolling dialog.
- **Security tab in sections**: Hardening policies, Hardening settings,
  Management & platform, Activity, **TLS test** and **Security review** - one at a
  time, each with its own count, instead of scrolling from section to section.
- **TLS test** (new): an SSL Labs style test of any SSL virtual server with an
  address (Gateway, content switching, load balancing, authentication). It speaks
  TLS to the virtual server's address from the dashboard - every protocol from SSL
  3.0 to TLS 1.3 and every cipher suite the server takes, in its order, with
  hand-built handshakes so the result does not depend on the dashboard's own
  OpenSSL - and reads the certificate and chain, trust and name, key exchange
  strength, secure renegotiation, compression, downgrade protection
  (TLS_FALLBACK_SCSV), OCSP stapling, HSTS and the security headers. Graded A+ to
  F (T when not trusted, with the grade if trusted) on the structure of the SSL
  Labs rating guide, with every finding and the NetScaler commands that fix it for
  that virtual server. Runs in the background; PDF export. Only a virtual server of
  the selected appliance, at its configured address, can be tested.
- **Security review** (new): a CISO-level report over every load balancing,
  content switching, Gateway and authentication virtual server - TLS versions,
  cipher suites, certificates (expiry, key size, signature, self-signed), HSTS,
  plain HTTP without a redirect, Web App Firewall and bot policies (bound, global
  or on the servers behind a content switch), security headers, the HTTP profile's
  handling of malformed requests, clear-text back ends, state - plus the Gateway
  and management-plane items of the hardening checklist (never counted twice).
  Each application gets a score and grade; the estate gets a grade, a risk level,
  an executive summary, *Fix first* and findings by area. Every finding has its
  impact, the recommendation and the commands. Set per application whether it faces
  the internet (severities follow), and **accept a risk** with a note - listed, not
  counted. **CISO report (PDF)** and Excel export. Marks are kept in
  `security_review.json` and copied to an external database.
- Built to take other vendors later: the TLS test, the rules, the scoring and the
  report are vendor-neutral (`posture/`); NetScaler is one adapter.

## 1.26.0
**Clusters: every node, the coordinator, and cluster events**
- **Every member is a node of its own.** The node list at the top shows the
  Cluster IP (CLIP) and each cluster node, the configuration coordinator marked
  (`ns-c1 · CCO`). A member is read at its own NSIP with the CLIP's account
  (system users are the same on every node of a cluster). Configuration tabs
  (Applications, Sessions, Security, Certificates, Unlock User) keep using the
  CLIP, where a cluster takes its configuration.
- **Node Statistics** shows the **cluster role** instead of "Unknown":
  *Configuration coordinator (CCO)* or *Member - not the coordinator* (on the
  CLIP: which node it reaches), with the node ID and priority, operational state,
  admin state (ACTIVE / SPARE / PASSIVE), health and sync state. The Cluster Nodes
  panel lists every node with the same.
- **All Instances**: a cluster's card lists every member with its own CPU and
  memory, CCO or operational state and health, and warns when a member is
  unreachable, not UP, out of service while its admin state is ACTIVE, out of
  sync, when there is no coordinator, or when the CLIP does not answer.
- **Failover tab for clusters**: the CLIP and every member are read every
  `HA_POLL_SECS`. A change becomes one event - **CCO change**, node unreachable,
  node out of service, node back, health failure / recovered, node setting
  changed - with every node before and after (role, operational and admin state,
  health, how the coordinator sees it, whether the dashboard reaches it, sync,
  priority, failed interfaces) and the cluster settings. The reason: an
  administrator's cluster command (`set cluster node -state`, `rm cluster node`,
  ...) with user and address, a health failure, a node that stopped answering or
  that answers but not to the cluster (backplane / heartbeats), an admin state set
  to SPARE / PASSIVE, or **preemption** (the node with the lower priority value
  taking the coordinator role back).
- Syslog from a member's NSIP is accepted for its cluster (only the CLIP was
  before, so the members' log lines were refused), and each member's own audit
  log is read; the checklist is still read once, through the CLIP.

**CPU usage of 4294967295%**
- NetScaler reports 4294967295 (-1 as an unsigned 32-bit number) while a CPU
  counter has no reading, typically on a node that just changed role. The Overview
  and the All Instances card now use the next counter that has a real reading
  (packet-engine, then management CPU) and show "—" when none has; only values
  from 0 to 100 are shown as a percentage. The same for memory.

## 1.25.0
**Security: every library up to date, no known vulnerability left**

The image of 1.24.0 carried 14 known vulnerabilities in its Python packages and
81 fixable HIGH / CRITICAL ones in its Debian layer: its base, `python:3.9-slim`,
stopped receiving updates when Python 3.9 reached end of life (October 2025).
1.25.0 has none that has a fix (pip-audit and Trivy, every severity).

- **Python 3.15** (was 3.9, end of life), on Debian 13.7; the Debian packages
  are upgraded at every build, so a release carries the fixes published until
  that day. pip is removed from the image after installing (it is not used at
  run time and bundles its own old copies of urllib3 and msgpack).
- **Python packages**: Flask 3.1.3 (was 2.3.3 - CVE-2026-27205), requests 2.34.2
  (was 2.31.0 - CVE-2024-35195, CVE-2024-47081, CVE-2026-25645), urllib3 2.8.0
  (was 2.0.4 - CVE-2023-43804, CVE-2023-45803, CVE-2024-37891, CVE-2025-50181,
  CVE-2025-66418, CVE-2025-66471, CVE-2026-21441, CVE-2026-44431,
  CVE-2026-97687, CVE-2026-97689), python-dotenv 1.2.4 (CVE-2026-28684),
  gunicorn 26.2.0, SQLAlchemy 2.1.6, pg8000 1.31.6; cryptography 50.0.2,
  PyMySQL 1.2.3, pymssql 2.4.6 and ldap3 2.9.1 were already the newest.
- gunicorn's new local control socket (25.1+) is switched off; HTTP/2 stays off
  and the HTTPS port still accepts TLS 1.2 and 1.3 only.
- **Browser libraries**: Chart.js 4.6.1 (was 4.5.1), jsPDF 4.2.1 (was 2.5.1 -
  CVE-2025-29907, CVE-2025-57810), jsPDF-AutoTable 5.0.9 (was 3.8.2), SheetJS
  0.20.3 (was 0.18.5 - CVE-2023-30533, CVE-2024-22363; newer SheetJS releases are
  published only on SheetJS's own CDN). Each file was checked against the
  publisher's checksum. Tailwind stays 3.4.17 - the newest in-browser build of v3.
- **Release pipeline**: every release build now fails when pip-audit or Trivy
  finds a known, fixable vulnerability in the image, and runs a new test of the
  NITRO client over HTTPS (self-signed certificate; an old appliance that offers
  only TLS 1.2 with AES256-SHA, which a default OpenSSL 3.5 client refuses; TLS
  1.3; verification on). GitHub Actions checkout and upload-artifact v7.
- Running from source now needs **Python 3.11** or newer (SQLAlchemy 2.1);
  `preflight.sh` / `preflight.bat` check for it.

Checked before release: every test suite on the new image; external databases on
PostgreSQL 18, MariaDB 11.8, MySQL 8.4 and SQL Server 2022; LDAP and LDAPS sign-in
with group membership against OpenLDAP; the HTTPS server, its headers and TLS
versions; the charts and all eight Excel / PDF exports in a browser; and the
appliance build, boot, upgrade and rollback test.

## 1.24.0
**Failover tab: every detail of each HA change**
- Click an event to open it, as on the Sessions tab. It shows **which address
  became what** (192.0.2.11 Secondary → Primary, 192.0.2.10 Primary → Unknown),
  **why it happened**, both nodes **before and after** - role, health (UP,
  partial / complete failure, SSL card, route monitor, INIT, disabled), HA status
  (ENABLED, STAYSECONDARY, ...), how its peer saw it, whether the dashboard could
  still reach it and why not, heartbeat packets received, sync state and sync
  failures, failed / silent / disabled interfaces, time in the role - the HA
  settings (dead and hello interval, fail-safe, max flips, INC), the appliance's
  own time of the change, and the appliance's log lines around it.
- **Why** is worked out from what the appliance says:
  - an administrator: `force ha failover`, `set ha node -hastatus`, `disable ha
    node`, `reboot`, `shutdown`, `install ns`, interface changes - with the user,
    their address and GUI / CLI / API, from the CMD_EXECUTED log lines;
  - a forced change (FORCE CHANGE) when no log line names the user;
  - the node's health: partial failure (with the interface), complete failure,
    SSL card failure, route monitor failure, restart (INIT), HA disabled;
  - **heartbeats lost**: the peer saw the node as UNKNOWN. When the dashboard
    cannot reach it either, the node stopped answering (powered off, crashed,
    restarting, network); when it still can, the link between the nodes failed;
  - **both nodes primary**, a node that is unreachable without a failover, and a
    node that answers heartbeats again.
- Both nodes are read every `HA_POLL_SECS` (default 15) in the background, so a
  failover is recorded with the state it happened in, also when nobody has the
  dashboard open. One event per change - no more separate "Role Change" and
  "State Change" rows per node. A change while the dashboard was stopped is found
  from the roles it kept.
- The appliance's HA log lines (STATECHANGE of the self / remote node, heartbeat
  messages) and HA-related commands are kept with the security events, from
  syslog or the audit log; other commands are not kept.
- Excel and PDF export of the Failover tab include the reason, the nodes after the
  change and the log lines.
- The failover table has a new `detail` column; an existing built-in or external
  database (PostgreSQL, MySQL / MariaDB, SQL Server) gets it on start. Older
  events stay and say they were recorded before the details were kept.

## 1.23.0
**Security tab**
- **Export the checklist** to Excel or PDF (buttons next to *Check again*): every
  item with what was detected on the node, your mark (who and when), what counts
  towards the score, and what was found - for an audit or a change request. The
  security events table keeps its own export.
- Removed: *Firmware includes the 2025 Gateway security fixes* (36 items).

**The dashboard's NetScaler user**
- The documentation now lists everything the dashboard runs on the NetScaler and
  which command policy allows it: the API only (no CLI, SSH or shell), `show` and
  `stat` (built-in `read-only`), `show audit messages` and `show system user` /
  `show system parameter` (`Dashboard_Read_Policy` - `read-only` does not allow
  them), and `unlock aaa user` (`Unlock_Users_Policy`). Nothing else is ever run.
- Unlock User tries `unlock aaa user` first - the call `Unlock_Users_Policy`
  allows - so a restricted user no longer leaves a refused command in the
  appliance's log before the unlock succeeds.

## 1.22.0
**Why the WAF events and log lines stopped**
- The dedicated NetScaler user documented in 1.21.0 had the built-in `read-only`
  command policy - and that policy does not allow `show audit messages` or any
  `show system ...` command. A dashboard signed in with that user could no longer
  read the appliance's audit log, which is where WAF violations, policy hits and
  failed logins come from when no syslog reaches the dashboard, nor the system
  users and parameters. The documentation now adds a third command policy,
  `Dashboard_Read_Policy`, that allows exactly those reads.
- The Activity panel now says so: when the audit log, or any object the checklist
  needs, is refused, it shows the appliance's own answer (for example "Not
  authorized to execute this command") and what the user is missing; a
  checklist item that could not be read says why.

**Security checklist** (37 items)
- Removed: Running configuration is saved.
- *No default SNMP community* is now **SNMP v3 only**: no v1/v2c communities,
  SNMPv3 users with authentication and encryption, traps over v3.
- *Drop invalid HTTP requests* is split into three items: drop invalid requests,
  **mark HTTP/0.9 requests as invalid**, **mark CONNECT requests as invalid**
  (marking without dropping is Partly).
- New: **management access limited by ACLs**, **geolocation** - only the
  countries you serve, with the built-in location database (only if you use
  it), **block TRACE and TRACK**, and **drop extra CRLF and extra data**.
- The checklist groups are shown in two columns side by side on wide screens.

## 1.21.0
- **Search on the Applications tab.** One box searches the applications (LB
  virtual servers) and the services and service groups at once - name, IP,
  port, type or state; several words narrow it down - plus a state filter (up,
  down, out of service) and a count of what is shown.
- **Why a session ended.** The Sessions tab has an **End Reason** column next to
  the start and end time: *Logoff*, *Idle timeout*, *Forced logoff (maximum
  session time)* or *Forced logoff (by an administrator)*, read from the
  Gateway's LOGOUT line; the line's own value is in the detail row. A session
  that ended without a logout line says so.
- **A dedicated NetScaler user for the dashboard**, documented (README and the
  website): API access only, the built-in `read-only` policy plus a command
  policy for `unlock aaa user`, a 15-minute idle timeout and at most 20
  connections.

## 1.20.0
**Security checklist: nine more items** (32 in all)
- Gateway settings: **strong ciphers only** - the ciphers bound to the Gateway
  virtual server or its SSL profile, cipher groups opened up; RC4, DES/3DES,
  export, NULL and MD5 are weak, SHA-1 CBC and the built-in DEFAULT group are
  Partly - with a strong group to bind; **session timeouts** (idle within an
  hour, a forced maximum); **account lockout** after repeated failed logins;
  **clientless access off** when it is not used.
- Management and platform: **management session timeout**, **no default SNMP
  community** (public / private), **running configuration saved**, **RPC nodes**
  on the secure channel (the password itself cannot be read and the item says
  so), and **named administrator accounts** instead of nsroot only.

**License & Capacity**
- The Gateway users line is gone.

## 1.19.0
**Security checklist: ten more items** (23 in all, in three groups)
- Gateway settings: only TLS 1.2 / 1.3 on the Gateway virtual servers, HSTS,
  no insecure TLS renegotiation, invalid HTTP requests dropped by the default
  HTTP profile, and login errors that do not reveal whether an account exists.
  TLS settings are read from the bound SSL profile when there is one.
- Management and platform: the management address serves management only
  (restrictAccess), Telnet and FTP off, strong system passwords, NTP
  synchronisation, and a firmware build that has the 2025 Gateway fixes
  (CVE-2025-5777, CVE-2025-6543, CVE-2025-7775: 14.1-47.48 / 13.1-59.22 and
  later), with the session kill commands to run after upgrading.

**License & Capacity**
- The edition (Premium / Advanced / Standard), the license **type** - LAS fixed
  bandwidth, LAS online, pooled, local file, vCPU, Express - the capacity, the
  **expiry date**, a **grace period** with the hours left, LAS enforcement, the
  license server and the Gateway user count.
- Amber within 30 days of expiry or during a grace period, red within 7 days (or
  3 days of grace); the All Instances card names the node and the date.
- The edition used to be guessed from the wrong fields (`wl` is the Web Logging
  feature, not "Standard").

**SDX**
- New deployment mode **SDX**: the node is the SDX **Management Service**
  (NITRO v2, read-only). Its view shows the platform (model, serial number,
  version, uptime), the Management Service's CPU, memory and disk, the platform
  license (throughput and instances used, what expires when), **hardware health**
  (power supplies, fans, temperatures, voltages), interfaces and disks, and every
  **NetScaler instance** on it: state, role, version, CPU, memory, throughput,
  cores and memory.
- An instance that is also added to the dashboard links to it ("Open"), and its
  own overview says which SDX it runs on; one that is not can be added from the
  list. The All Instances card shows the SDX's instances, hardware errors and
  expiring licenses. Tabs that are about a NetScaler's traffic are hidden for an
  SDX, and their endpoints refuse it.

- `tests/test_platform.py`: license types, expiry and grace levels, the SDX view,
  the wall card, the links between an SDX and its VPX, against stand-ins.

## 1.18.1
- **Security checklist, as meant.** The TCP item is now **enhanced ISN
  generation** (`set ns tcpparam -enhancedISNgeneration ENABLED`) instead of SYN
  cookies and spoofing protection. The WAF item is NetScaler's **built-in WAF
  protection** for the Gateway (`set aaa parameter -wafProtection AUTH VPN
  PORTAL`): all three listed is *In place*, some is *Partly*, DEFAULT or DISABLED
  is pointed out.
- The storage tests now also pass on **Microsoft SQL Server 2022**, security
  events included.

## 1.18.0
**Security tab (new)**
- **Hardening checklist.** Thirteen items for a NetScaler Gateway: the six
  Gateway policies (login audit logging for 13.1 and 14.1, brute-force rate
  limiter, session cookie hijack prevention, IP reputation drop, EPA Referer
  check, SAML hardening) and seven appliance settings (Web App Firewall on Auth,
  VPN and Portal, a Content-Security-Policy header, HttpOnly authentication
  cookies, cookie version 1, TCP SYN-flood / spoofing / RFC 5961 protection,
  secure-only management access, and syslog to this dashboard).
- Each item is **detected on the selected node** over NITRO, read-only - a policy
  renamed by the administrator is still recognised by its rule - and shows what
  was found: where it is bound, its hit count, what is missing (a policy that is
  not bound, a feature that is off, a log action that does not exist).
- Items can be marked **Done** or **Not relevant** (for SAML or EPA when they are
  not used); the marks are kept per instance, with who set them, and copied to
  the external database with the other settings.
- Clicking an item shows what it does, what to watch out for, and the commands,
  for the node's NetScaler version, filled in with the instance's Gateway virtual
  server, the node address and this dashboard's address, with a copy button.
- Corrections to the supplied commands: the rate limiter's selector was created
  under another name than the limit identifier refers to; the 13.1 login logging
  needs the two responder policies too; user-defined audit messages must be
  switched on (`userDefinedAuditlog`); logging policies bind with NEXT.
- **Activity**: WAF violations, blocks, brute-force blocks, hijack resets, failed
  logins and locked accounts over the last hour, day or week; events over time;
  WAF violations by check; the hit counters of every checklist policy with their
  trend; top source addresses and URLs; and a searchable, exportable table of
  every event with all its fields and the original log line (native and CEF
  formats).
- **Where the events come from**: the dashboard receives syslog on UDP and TCP
  514 - only from the address of a configured node - and, until that is set up,
  reads the appliance's last 256 audit lines every minute. Events are stored like
  the other history: the retention period, a cap of `SECURITY_MAX_EVENTS`, and
  the external database (they wait locally while it is unreachable).

**Sessions**
- Sessions were requested from a NITRO object (`vpnsession`) that does not exist
  on NetScaler; an error there could cost the whole live list. They now come
  from `aaasession`, which lists every connection separately: one row per user,
  address and virtual server, with the Gateway named from the virtual server's
  address, the group, intranet IP, destinations and open connections, and the
  live ICA connections (TCP and EDT) with the application server's name.
- The Gateway's own log lines (SSLVPN LOGIN / LOGOUT / ICASTART / ICAEND, AAA
  LOGIN_FAILED, and the login audit policy) complete each session: the real login
  and logout time and duration, logout method, Gateway session id, client type
  (ICA proxy, clientless, full VPN), operating system, Workspace app or browser,
  Gateway FQDN, user agent, bytes, and every published application started with
  its server, start and end. Sessions that ended before the dashboard saw them
  are shown from their log lines; failed sign-ins keep their failure reason for
  the whole retention period.
- Time filter: a session that overlaps the range is shown (an active session that
  began before "From" used to be hidden), and "To" left on its default means
  "until now" (sessions that started after the page was opened were hidden). The
  same on the Failover tab.

**Settings and tests**
- New settings: `SYSLOG_PORT`, `SYSLOG_EXTRA_SENDERS`, `SYSLOG_ADVERTISE_ADDRESS`,
  `SECURITY_POLL_SECS`, `SECURITY_MAX_EVENTS` (see `.env.example`).
- `tests/test_security.py` (68 checks, with `tests/fake_netscaler.py`, a stand-in
  that answers like NITRO); the storage tests cover security events on
  PostgreSQL, MySQL and MariaDB; the boot test sends syslog into the appliance
  over UDP and TCP and finds the events in the external database.

## 1.17.0
- **Works without internet access.** The pages used to load their styling,
  charts, Excel/PDF export and fonts from public CDNs, so a browser on a closed
  management network showed the dashboard unstyled. Those files (Tailwind CSS,
  Chart.js, SheetJS, jsPDF with AutoTable, Inter and JetBrains Mono) are now part
  of the dashboard, in `static/vendor`, each the published file with its checksum
  recorded and tested. The content security policy no longer allows any other
  host.
- **Time zone.** The appliance was fixed to Israel time. The console menu has
  **Time zone**: pick a zone (or type part of a name to search) and the appliance
  and the dashboard both use it - the times on the page, in the failover history
  and in exports. Nothing changes until you choose one. With Docker, set `TZ` in
  `.env`.
- New test `tests/test_offline.py` (no page may reference another host, every
  bundled file matches its checksum, the time zone follows `TZ`); the boot test
  changes the time zone from the console and checks that the dashboard runs in
  it.

## 1.16.3
A release of fixes from a full QA pass (security, robustness, appliance, docs).

**Security**
- **Upgrade agent (appliance).** The agent runs as root and used to write its
  status through a file name inside the dashboard's data directory; a link
  planted there made root overwrite any file on the appliance. It now works from
  inside the real directory, renames finished files into place and installs from
  a private copy of the upload.
- **Script injection.** A virtual server's port and state, and an HA node's
  state, were written into the page without escaping - a NetScaler object could
  run script in the administrator's browser. Every value from an appliance is now
  text. The content security policy no longer allows `eval`.
- **Credentials stay where they belong.** NITRO / Next-Gen calls never follow a
  redirect (the credentials would have gone with it). A stored NetScaler or
  database password is only reused for the address and user it was entered for:
  changing the address with the password left blank now asks for it again
  instead of sending it to the new address.
- **Admin login.** A damaged `auth_config.json` (a crash or a full disk while it
  was being written) used to reset the login to `admin` / `admin`; now local
  sign-in stays closed until it is reset on purpose from the console. Five wrong
  attempts from one address lock that address out for five minutes. Passwords
  need 8 characters and cannot be the current, default or an obvious one.
  Logging out needs a POST, so a link elsewhere cannot do it.
- **LDAP allowed group.** A group given as a full DN means exactly that group;
  before, any group with the same name in another OU or domain was accepted.
- **Certificate upload.** An uploaded certificate is loaded with the TLS library
  before it replaces the working one, so a half-pasted chain or a weak key can no
  longer take HTTPS down; expired, not-yet-valid and CA certificates are refused,
  and the previous pair is kept. The console has **New web certificate** as a way
  back.

**Robustness**
- **Settings files are written atomically.** A full disk or a power cut can no
  longer leave an empty file; a damaged `nodes_config.json` no longer stops the
  dashboard from starting (it is kept as `.corrupt`).
- **Unreachable NetScalers no longer block the dashboard.** Start-up does not
  wait for them (40 dead nodes: 5 s instead of over 200 s, which could make an
  upgrade roll back); a node that stopped answering is left alone for a few
  seconds; background refreshes do not pile up. Three tabs on a dead HA pair used
  to make sign-in time out.
- **Failover history.** One failover is recorded once (it could be recorded five
  times with several tabs open); state is kept per instance, so two deployments
  using the same management addresses no longer produce endless false events.
- **Sessions.** One unreadable row no longer drops the whole list; two sessions
  of one user without a session key are kept apart; the audit-log parser handles
  non-ASCII user names, ignores App Firewall lines and never shows `nsroot`.
- **External database.** A row the server refuses (a NUL byte, for example) is
  skipped instead of marking the database unreachable for good; history is moved
  in steps without holding requests up (PostgreSQL: several times faster);
  settings from another dashboard are validated before use; an older dashboard
  no longer overwrites settings saved by a newer one; a damaged connection file
  is reported instead of silently ignored.
- **Built-in certificate.** It names the appliance's host name and addresses (so
  the address shown on the console validates once the CA is installed), follows
  `TLS_SAN` changes, and is renewed before it expires.
- Bad values in the settings file (text where a number belongs, quotes) no
  longer stop the start; `GUNICORN_WORKERS` is ignored (more than one worker
  broke sign-in); an unknown instance or node in a request is an error instead of
  silently meaning the first one; API calls without a session get 401.
- **Unlock user** reports success only when the appliance confirms it, shows the
  appliance's own reason otherwise, and logs who unlocked whom.

**Appliance and release**
- Console menu: leaves when its input ends (it used to spin), refuses addresses
  that cannot work (leading zeros, loopback, a gateway outside the subnet) and
  says when a static address did not take effect.
- Release workflow: upgrades from the newest *older* release, fails if that
  cannot be determined, and never publishes from a manual run. The boot test now
  proves the static-address step and that the OVA manifest covers the disk.

**Known, not changed in this release**
- The page still needs inline scripts, and loads its styling and chart
  libraries from public CDNs (a browser without internet access shows it
  unstyled).
- A response that trickles in slowly can still hold a request for as long as the
  appliance keeps sending.

## 1.16.2
- **SQL Server is now tested.** The external database feature was run end to end
  against Microsoft SQL Server 2022 (storage tests and the real dashboard:
  connect, encryption on and off, an outage and recovery, a restart, restoring
  a second dashboard). Two things that turned up are fixed:
  - Session ids and failover keys now compare **case-sensitively** on SQL Server,
    as on every other backend; before, two sessions whose ids differed only in
    case were stored as one. Tables created by 1.16.0 / 1.16.1 keep the old
    behaviour - to rebuild them, switch to the built-in store, drop the three
    `nsd_` tables and connect again.
  - SQL Server errors are shown as one readable line ("Login failed for user
    ...") instead of the driver's multi-line dump.
- **Settings from a newer dashboard are never loaded by an older one.** The copy
  of the settings in an external database now records its format. Choosing
  "use the settings in the database" on a dashboard that is too old for them is
  refused with an explanation, instead of leaving an admin login it cannot
  check. (Releases before 1.16.2 do not have this check: when restoring, use an
  appliance at least as new as the one that saved the settings.)
- The "database already holds settings" prompt shows which version saved them.
- Building the image from a folder that contains another checkout (and its
  `dist/`) no longer copies those release files into the image.

## 1.16.1
- **Stronger storage of the admin password.** The local admin password is now
  kept as a salted **scrypt** hash (PBKDF2-SHA256 where Python has no scrypt)
  instead of an unsalted SHA-256 digest, so reading `auth_config.json` - or the
  copy of the settings in an external database - no longer allows fast offline
  guessing. Password checks compare in constant time.
- **Nothing to do on upgrade.** A password stored by an earlier release still
  signs in, and is re-stored in the new format on that first successful sign-in.
  The default `admin` / `admin` login and its forced change work as before.
- Once a password has been re-stored, a release older than 1.16.1 can no longer
  check it: upgrade every dashboard that shares an external database, and after
  going back to an older release reset the admin password (console menu, or
  delete `auth_config.json` and restart).
- New `tests/test_auth.py` covers the default login, the forced change and
  sign-in with a hash from an earlier release.

## 1.16.0
- **External database.** New **Settings -> Database**: keep the dashboard's data in
  your own **PostgreSQL, MySQL / MariaDB or Microsoft SQL Server** instead of the
  built-in store. It holds session and failover history plus a copy of the
  settings (instances, admin login, LDAP, HA state), so a replacement appliance
  can be pointed at the database and pick everything up. Connect by server /
  port / database / user or by a connection URL; **Test Connection** proves the
  settings work and leaves nothing behind. Encryption can be off, on, or on with
  certificate verification (a CA can be pasted).
- **Built to survive the database being down.** Sign-in and settings never wait
  for it. During an outage new history is kept on the dashboard, a banner says
  so, and everything waiting is moved into the database when it answers again.
- Connecting moves existing history into the database; switching back copies it
  back. If the database already holds another dashboard's settings you choose
  which side wins - nothing is overwritten silently.
- The storage layer now runs on SQLAlchemy for both the built-in SQLite file and
  external servers; database files from earlier releases are used as they are.
  New `tests/test_storage.py` runs the storage tests against real servers.
- **Release tests.** The appliance boot test now also connects the appliance to a
  PostgreSQL server over TLS, stops and restarts it, and - new - upgrades the
  *previous release's* appliance with this release's upgrade file.
- SQL Server support is implemented but has not been run against a real server
  yet; PostgreSQL, MySQL and MariaDB are tested end to end.

## 1.15.0
- **Virtual appliance.** The dashboard now ships as an **OVA**: a minimal Debian 13
  virtual machine with Docker and the dashboard pre-installed, for VMware ESXi /
  Workstation / Fusion and VirtualBox. Import it, power it on, and browse to the
  address shown on its console (the screen follows address changes, and says so
  when there is no address yet) - nothing is installed on a host. A console menu
  (`nsadmin`) sets a static address, the hostname and SSH access, restarts the
  dashboard and resets the web admin password. The container uses host networking
  with Docker's bridge disabled, so no `172.17.x.x` route can shadow a NetScaler
  subnet; machine-id, SSH host keys and TLS material are generated per appliance.
- **Upgrades by upload.** A release is also published as a single **`.nsu`** file,
  uploaded in the new **Settings -> Software & Upgrade** section. The dashboard
  validates it (product, version, checksums; older versions are refused) and
  hands it to a host-side agent - the container never gets the Docker socket. The
  agent verifies it again, loads the new image beside the running one, restarts
  and health-checks it, and **rolls back automatically** if the new version does
  not come up. Configuration, history and certificates are not part of the swap.
- **The app knows its version.** Shown next to the logo and in Settings; new
  `GET /healthz` (liveness + version) and `GET /api/appliance/status`.
- **Release pipeline.** `appliance/build.sh` builds the OVA and the bundle with
  nothing but Docker; `appliance/smoke-test.sh` boots the OVA in QEMU and tests
  first sign-in, an upgrade by upload, a forced rollback and the console menu
  (over the serial port). The disk is written with VMware's open-vmdk so that
  VMware's importer accepts the OVA's checksum manifest. A pushed tag runs both
  in GitHub Actions and publishes the files as a GitHub Release with `SHA256SUMS`.
- The Docker / Python instructions remain for development, but the appliance is
  now the supported way to install and upgrade.

## 1.14.0
- **Preflight dependency check.** New `preflight.sh` (Linux/macOS) and
  `preflight.bat` (Windows) verify everything needed *before* the first install
  and print a download link for whatever is missing: Git, Docker, the Docker
  **daemon actually running**, Compose v2 — or Python 3.9+/pip with
  `preflight.sh python` for the source install — plus a warning if ports 443/80
  are already taken. Read-only (installs and changes nothing) and exits non-zero
  when a required dependency is absent, so it can gate a scripted setup.
- **Per-OS dependency guide on the docs site.** A new
  [Before you install](https://net-scaler-dashboard-web.vercel.app/docs.html#deps)
  section lists every dependency for **Windows / macOS / Linux**, split by install
  route (Docker vs from source), each with what it's for and a verified download
  link — including WSL 2, the Compose v2 plugin, Docker's non-root post-install
  step, and Docker Desktop alternatives (Rancher, Podman, OrbStack, Colima). The
  page preselects the visitor's OS.

## 1.13.0
- **Fix: Applications failed to load on a Next-Gen node.** The page requested
  `/api/applications` whenever a node was in Next-Gen mode — **a route that never
  existed**, so the tab always showed "Failed to load". It now uses the one
  endpoint that serves both stacks. And when Next-Gen reports **no** applications
  (common: the appliance runs Next-Gen but its config is still classic LB
  vServers), the dashboard **falls back to NITRO** instead of showing an empty
  table, so those vServers finally appear.
- **Fix: every service showed `UNKNOWN`.** Services report their runtime state in
  NITRO's `svrstate` field, but the table read `curstate` (which only exists on
  vServers), and it read `ip` where a service exposes `ipaddress`. Both now use
  the correct fields with fallbacks, so services show their real UP / DOWN /
  OUT OF SERVICE state and address.
- **Service groups are shown.** The backend had always returned them and the
  table silently ignored them; they now appear as `GRP` rows with their effective
  state and bound-member count. Services and service groups are also read over
  NITRO on Next-Gen nodes (they're NITRO objects), instead of returning empty.
- **Tabs follow the live primary.** Applications, Failover, Sessions,
  Certificates and Unlock User now open on the node that currently holds the
  **PRIMARY** role — reported by the new `primary_node` field in `/api/caps` —
  rather than whichever node happened to be selected. After a failover the tabs
  follow the new primary automatically. Overview still honours the node picker so
  you can inspect either node.

## 1.12.2
- **API capability is re-checked automatically; the "Re-detect API" button is
  gone.** A node's capability was decided once at startup, so a node that was
  briefly unreachable at boot stayed marked NITRO forever — even after the
  Next-Gen API was enabled and working on it. Detection now re-runs in the
  background every `API_DETECT_INTERVAL_SECS` (default **600s**, `0` disables),
  so it corrects itself with no restart and no button to press.
- **No real IP addresses in the repo or on the website.** The README example
  config and the site's HA preview used actual lab addresses; both now use the
  RFC 5737 documentation range (`192.0.2.x`), matching
  `nodes_config.example.json`. Appliance addresses belong in your (gitignored)
  config, never in committed files.

## 1.12.1
- **Sessions are AAA/gateway only — management logins are gone.** The audit-log
  parser matched *any* login event, so admin-plane activity (`API/CLI/GUI
  CMD_EXECUTED`, `SSHD` logins, role-based-auth messages for `nsroot`/`nsapi`)
  showed up as session rows. Management-plane lines are now skipped, and any
  account that exists as a **system user** on the appliance is excluded by name,
  so only real end-user AAA/gateway events (e.g. `SSLVPN` / `AAATM` login
  failures and lockouts) are listed. Rows are labelled `AAA login` / `AAA lockout`.
- **Legacy management rows are purged from history.** Builds 1.9.0–1.12.0 stored
  `Management` / `Mgmt login` / `Mgmt lockout` rows, which lingered for the 7-day
  retention window even after the feature was removed. They're now deleted on
  startup, so the tab is clean immediately rather than a week later.

## 1.12.0
- **Service / Application status colours now reflect the real state.** The tables
  coloured anything containing `UP` green and everything else red, so
  **PARTIAL-UP showed as healthy green** and **OUT OF SERVICE showed as a red
  failure**. States are now classified properly: `UP` green, `DOWN` red, and
  `OUT OF SERVICE`, `GOING/TRANSITION TO OUT OF SERVICE`, `PARTIAL-UP`,
  `DISABLED` and `UNKNOWN` in amber (the same warning colour as a forced HA
  mode). An unrecognised state is amber rather than falsely green.
- **Fix: the Next-Gen API was never used, even on 14.1 with it enabled.** Two
  causes: (1) the Next-Gen client did **not** mount the legacy-cipher TLS adapter
  that NITRO got in 1.4.0, so its login failed the same OpenSSL handshake that
  broke NITRO over 443; and (2) capability detection only ran **at startup and on
  settings save**, so enabling Next-Gen on the appliance afterwards was never
  noticed. Every failure was also swallowed silently, leaving no way to tell why.
- **Detection is now explainable and re-runnable.** `/api/caps` reports *why* each
  node is on its API mode, the capability line shows it on hover (and turns green
  for Next-Gen), and a **Re-detect API** button re-runs detection live — no
  restart. New `POST /api/detect-api` and `GET /api/nextgen-debug` (appliance
  version, which management paths answer, and the real login error). The
  management path is overridable via `NEXTGEN_BASE_PATH`.

## 1.11.0
- **All-instances health wall.** A new **All Instances** tab shows every configured
  deployment as a status card — overall state (**Operational / Degraded /
  Unreachable**), how many nodes are up, and per node the hostname, IP, HA role,
  HA status and live CPU/memory. Forced HA modes and unreachable nodes are called
  out as warnings on the card. **Click a card to open that instance** and land on
  its Overview; the instance switcher follows along. With more than one instance
  the wall is the landing view (a single instance goes straight to its dashboard).
- Backed by **`GET /api/instances-health`**, which probes every instance *and*
  every node **in parallel**, so the wall stays fast with a large fleet; the
  node picker is hidden on the wall, and the wall auto-refreshes on a slower
  cadence (15s) than the per-node Overview since each pass touches the whole fleet.

## 1.10.0
- **HA status is now shown, including STAYPRIMARY / STAYSECONDARY.** The dashboard
  only read a node's `state` (Primary/Secondary) and ignored NITRO's `hastatus`,
  so *forced* HA modes were invisible — a node pinned with
  `set ha node -hastatus STAYPRIMARY` looked like an ordinary primary even though
  **failover is suppressed**. The HA panel has a new **HA Status** column
  rendering the real code: `Stay Primary (forced)` / `Stay Secondary (forced)`
  (amber, with a ⚠ marker), `Up` (green), and failure states such as
  `Route Monitor Failed`, `Partial/Complete Failure` (red), plus `HA Disabled`,
  `Initializing` and `No Peer`. Unknown codes are shown verbatim rather than
  dropped. The node's Overview panel gained a matching **HA Status** row.
- **Fix: a healthy Secondary was flagged red.** The HA table coloured any state
  that wasn't `UP`/`PRIMARY` as an error, so a perfectly healthy `Secondary`
  showed as danger. Secondary is now blue (normal standby); only genuine
  down/failed states are red.
- **HA panel also shows the node name/hostname** alongside the IP.

## 1.9.2
- **Fix: sessions (and failover events) vanished on days 1–12 of the month.** The
  date-range filter parsed the dashboard's own `DD/MM/YYYY HH:MM:SS` timestamps
  with JavaScript's `new Date()`, which reads them as **US M/D/Y** — so
  `03/08/2026` (3 Aug) became **8 March**, fell outside the default "last 24
  hours" window, and every row was filtered out. On days 13–31 the same string was
  an *invalid* date, which the filter let through — which is why the tab appeared
  to work for most of the month and then emptied. Timestamps are now parsed
  explicitly as day-first, for both the Sessions and Failover filters and for
  display.
- **Fix: audit-log timestamps were in the wrong order.** NetScaler writes
  `MM/DD/YYYY:HH:MM:SS`; Failed/Locked rows now convert it to the dashboard's
  day-first format so they sort and filter correctly.

## 1.9.1
- **Failed/Locked rows now persist** (they were vanishing a moment after appearing).
  They were read live from the audit log, which only holds recent messages — once
  a failed-login line scrolled out of that window it disappeared on the next poll.
  They're now stored in the history DB with an explicit status, so each failed
  attempt (time-stamped, per attempt) and each lockout sticks for the retention
  window (default 7 days).
- **Removed active management sessions from the list.** Listing every live admin
  session (e.g. `nsroot`) was noise. The Sessions tab now shows only what was
  asked for — **Failed** attempts and **Locked** accounts — plus any real
  VPN/AAA sessions.

## 1.9.0
- **Management (system) sessions & logins.** On an LB-only appliance there are no
  Gateway/AAA sessions — the real logins are **management** ones. The Sessions tab
  now lists active admin/API/CLI sessions from `/config/systemsession` (type
  `Management`, shown Active while live, Terminated after logout), so you finally
  see who's connected even without a Gateway configured.
- **Failed logins & lockouts from the audit log.** `Failed` and `Locked` rows are
  now parsed from the appliance **audit log** (`/config/auditmessages`) — the real
  source for management accounts (which aren't in `aaauser`). A failed sign-in
  shows status `Failed`, the attempt time and source IP, with the raw log line in
  the expanded detail; a lockout shows `Locked`. AAA-user lock/fail detection is
  still included for Gateway deployments.
- **`/api/session-debug`** now also dumps `systemsession` and recent
  login-related `auditmessages`, so the failed/locked parser can be tuned to a
  specific build's log format.

## 1.8.1
- **Fix: a node's hostname could blank out on a brief blip.** The header/node
  labels are fetched live from each node; when a node (typically the **secondary**)
  was momentarily unreachable, its name fell back to the generic "Secondary". The
  dashboard now caches the last-known hostname per node and keeps showing it
  through a transient outage.
- **`/api/session-debug` is now a one-shot diagnostic.** It reports, per node,
  **reachability + the hostname NITRO returns** (so the "secondary hostname
  missing" case is obvious), alongside the redacted raw field names for
  `hanode` / `vpnsession` / `aaasession` / `vpnicaconnection` / `aaauser` /
  `systemuser` — everything needed to pin gateway/locked/failed mapping to a
  specific build, in a single page.

## 1.8.0
- **Sessions: failed attempts & locked accounts.** The Sessions tab now also lists
  non-connection events — a **Failed** row (status `Failed`, the attempt time in
  Start, End left blank) and, when an account is locked on the NetScaler, a
  **Locked** row. Both are live appliance state (best-effort from `/config/aaauser`),
  shown on top of the stored session history.
- **Gateway name resolution.** The main session list is now enriched from live ICA
  connections (`/config/vpnicaconnection`), which carry the gateway/vserver name —
  so a session whose own object omitted it (including the AAA placeholder) shows
  the real gateway when the user has an active gateway/ICA connection.
- **New `/api/session-debug`** — a redacted, value-truncated dump of the raw
  `vpnsession` / `aaasession` / `vpnicaconnection` / `aaauser` / `systemuser`
  fields, so session field mapping (gateway, locked, failed) can be pinned to your
  appliance's exact NITRO field names across builds.

## 1.7.1
- **One-command upgrade.** New `upgrade.sh` (Linux/macOS) and `upgrade.bat`
  (Windows) do the whole update: re-attach to `main`, fast-forward to the latest
  release, then rebuild the **version-tagged** image and print what's running.
- **Fix: upgrades could build an old version tag.** The documented
  `git pull && git checkout vX.Y.Z` flow left the repo in *detached HEAD*, where a
  later `git pull` errors — so the working tree (and `VERSION`, which the image tag
  is read from) could stay on the previous release and the rebuilt image came out
  mislabelled. The upgrade scripts use `git checkout main && git pull --ff-only`,
  which always lands on the newest release **and recovers a detached-HEAD
  checkout**. `COMPOSE_FILE` is honored so reverse-proxy deployments upgrade the
  same way.

## 1.7.0
- **Multiple NetScaler instances.** The dashboard now manages many deployments at
  once — e.g. two HA pairs plus three standalones — instead of a single one. An
  **Instance switcher** in the header scopes every tab (Overview, HA, Sessions,
  Certificates, Unlock…) to the selected deployment, and **Settings → NetScaler
  Instances** lets you add/rename/remove instances, each with its own mode
  (standalone / HA / cluster) and node credentials. Config, session history and
  failover history are all keyed per instance. Your existing setup is migrated
  automatically into a single **"Default"** instance on first start — nothing to
  reconfigure. (First half of the multi-instance work; an all-instances health
  wall lands next.)
- **Docs:** clarified HA resilience — with one node of an HA pair down, the
  dashboard keeps polling the survivor (HA status fails over to whichever node
  answers), marks the dead node offline, and still records the failover; a dead
  node fails fast via the ~3s connect timeout rather than hanging.

## 1.6.1
- **Fix: Sessions tab showed the same session on many rows.** History was keyed on
  `(node, user, type, IP, start_time)`, but the start time is derived per poll
  (`now − duration`) and the source IP differs between the VPN and AAA views of a
  session — so a single session fragmented into a new row on every refresh. Rows
  are now keyed on the **stable NITRO session id** (`sessionkey`/`sessionid`, with
  a `user|kind` fallback), so each real session is **one line** that refreshes in
  place. A later poll's blank/`Unknown` IP or gateway no longer overwrites a good
  value already captured. Old-schema session tables migrate automatically on
  startup (the 7-day history rebuilds itself on the next poll).
- **Better gateway resolution.** The gateway/vserver lookup now checks more NITRO
  field names (`authnvsname`, `agname`, `vpnvservername`, `tmvserver`, …), and
  pure AAA/Web sessions — which have no gateway vserver — now read `N/A (AAA)`
  instead of a misleading `Unknown`.

## 1.6.0
- **Fix: LDAP group check for Domain Admins / primary groups.** The allowed-group
  match only looked at `memberOf`, which never contains a user's *primary* group
  (e.g. Domain Admins). It now uses AD **tokenGroups** (covers primary + nested
  groups), looks the group up by CN so an `OU=`/`CN=` or path typo still matches,
  and falls back to a lenient `memberOf` compare for non-AD directories.
- **Persistent data directory / no more re-configuring on updates.** All runtime
  state (config, LDAP, DB, certs, session secret) now lives under `DATA_DIR` on a
  Docker **named volume** (`ns_data`), so `git pull` / image rebuilds never touch
  it. Existing root-level files are migrated in automatically on first start, and
  loaders fall back to the legacy location so nothing is ever lost.
- **Richer Sessions tab.** Columns now show source IP, connection type
  (VPN / Web-Workspace / AAA) and start/end. Clicking a session expands a sub-row
  with the gateway, connection kind, protocol, end resource, intranet IP and
  client OS, plus live ICA/RDP connection detail (`/api/session-ica`) when the
  session is still active.

## 1.5.1
- **LDAP settings UX.** Filling in the LDAP fields and saving without ticking the
  small "Enable" checkbox left `enabled=false`, so the login page kept the LDAP
  button greyed out and it looked like nothing had saved. The Enable control is
  now a prominent labelled row with an **Enabled/Disabled status badge**, and
  saving a configured-but-disabled setup returns an explicit warning telling you
  to tick Enable.

## 1.5.0
- **Local history database.** New `dashboard.db` (SQLite, stdlib — no external
  service) stores **failover events** and **session history**, so those tabs show
  real history instead of only what's currently live on the appliance. Sessions
  are de-duplicated per (node, user, type, IP, start) and flip from `Active` to
  `Terminated` once they stop being seen.
- **Time-based retention.** A background pass runs at startup and hourly,
  deleting anything older than `RETENTION_DAYS` (**default 7**) — at least a
  week of history, and the file can't grow unbounded. Legacy
  `failover_history.json` is imported once on first start. New
  `GET /api/history-stats` reports size, row counts, oldest data and the window.
- **Login: the LDAP option is now always visible.** Previously the
  LOCAL/LDAP switch was hidden entirely until LDAP was configured, so it looked
  missing. It now always renders, with the LDAP button disabled plus a hint
  pointing to Settings → LDAP until it's set up.

## 1.4.1
- **Version-tagged Docker images.** The image is now built as
  `netscaler-dashboard:<version>` (was compose's auto-generated
  `netscaler-dashboard-netscaler-dashboard:latest`) and the version is stamped in
  as an OCI `org.opencontainers.image.version` label plus an `APP_VERSION` env.
  Build with `APP_VERSION=$(cat VERSION) docker compose ... up -d --build`.

## 1.4.0
- **Fix: HTTPS/443 to the NetScaler returned no data.** Appliance management
  interfaces negotiate legacy ciphers (TLSv1.2 + `AES256-SHA`) that OpenSSL 3
  rejects at its default security level, so the connection was reset while
  HTTP/80 worked. NITRO HTTPS calls now use an adapter with `SECLEVEL=1`, and
  `NITRO_VERIFY_SSL` defaults to `0` (appliances use self-signed certs).
- **New Certificates tab** (between Sessions and Unlock User): installed
  certificates with subject/issuer CN, key type/size, expiry countdown and
  status; a visual **certificate chain** view (leaf → intermediate → root) built
  from the appliance's cert links; and a **CRL** table with success/failed
  status. Backed by `GET /api/certificates`.
- **Settings:** choosing HTTPS auto-fills port 443 and HTTP auto-fills 80 — still
  editable by hand.
- **Login:** the auth-source selector is now a two-button switch
  (**LDAP Login** / **Local Admin**) matching the requested design.

## 1.3.1
- **Fix: password change / login not sticking.** Gunicorn ran multiple worker
  processes, each caching its own copy of the auth/config state, so a password
  change saved on one worker wasn't seen by the others and a later login could
  hit a stale worker. Now runs a single threaded worker so in-memory state
  (auth, nodes, LDAP config) is always consistent.
- **Bounded local storage** (no database — data lives in JSON files + stateless
  session cookies). Failover history now self-prunes: at 80% of a 5000-event cap
  it trims back to 50%, keeping the newest events, so `failover_history.json`
  can't grow without bound. The log file (`netscaler_complete.log`) now rotates
  at 5 MB × 3 backups. Both limits are env-configurable.

## 1.3.0
- **Login auth-source selector** — once LDAP is enabled, the login page shows a
  segmented **LOCAL / LDAP · AD** toggle so users pick which backend to
  authenticate against; the choice is honored server-side. The local admin
  account is always reachable via LOCAL to avoid lockout. Purple-accented styling.

## 1.2.0
- **LDAP/AD configuration in the UI** — new Settings → LDAP / Active Directory
  section to enable LDAP and set server, port/SSL, base DN, bind account, user
  attribute, timeout and optional allowed-group DN, with a **Test Connection**
  button. Persists to `ldap_config.json` (gitignored); `LDAP_*` env vars are now
  just defaults. The bind password is never sent back to the browser, and leaving
  it blank keeps the stored one. The local admin account always works.

## 1.1.1
- Fix "Failed to save settings" caused by the idle timeout: real user interaction
  (typing, clicking, mouse movement) now keeps the session alive via a throttled
  `/api/ping` keepalive, so you're not logged out mid-configuration. A truly idle
  session still expires and now redirects cleanly to the login page with a
  "session expired" notice instead of a generic error alert.

## 1.1.0
- **Session inactivity timeout** — logs users out after N minutes of inactivity
  (default **15**), configurable in Settings → Session Timeout. Enforced
  server-side (sliding); background auto-refresh polls don't reset the clock, and
  an expired session redirects to the login page.
- **Faster first load** — the overview now fetches system-stats and HA status in
  parallel, and NITRO calls use a short connect timeout
  (`NITRO_CONNECT_TIMEOUT_SECS`, default 3s) so an unreachable node fails fast
  instead of hanging for the full read timeout.

## 1.0.1
- Security hardening: escape the unlock-result message before inserting it into
  the DOM (removes a self-XSS / defense-in-depth gap flagged in security review).

## 1.0.0
Initial versioned release.

- HTTPS on 443 with a local-CA-signed certificate (auto-generated on first boot),
  replaceable from Settings; CA download and CSR generation supported.
- Local and LDAP/Active-Directory authentication.
- Standalone, HA-pair, and cluster (CLIP) deployment modes.
- Security response headers (CSP, HSTS, X-Frame-Options, etc.) and optional
  reverse-proxy support (`ProxyFix` + nginx example).
- Secret/state files kept out of git; random persisted session secret; secure cookies.
- Dockerised (`netscaler-dashboard`), with a direct-443 and a reverse-proxy compose.
