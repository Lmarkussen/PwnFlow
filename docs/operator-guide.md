# PwnFlow

PwnFlow is a Go-based Active Directory enumeration orchestrator for authorized assessments. Version 0.1 launches a dark, green-accented Bubble Tea TUI after validating LDAP connectivity and credentials, and provides protocol-scoped NetExec LDAP and SMB enumeration.

Unless `--password` is explicitly supplied, startup prompts for a password in raw terminal mode and displays one `*` per entered character. Backspace, Enter, and Ctrl+C are supported; terminal settings are restored on every exit path. Supplying passwords on command lines can expose them through process inspection and should be avoided on shared systems.

### Logging in with an NT hash

`--hash <NT>` (also `:NT` or `LM:NT`) replaces the password; it cannot be
combined with `--password`, and no prompt is shown. Every credential-using tool
gets its own hash option - NetExec `-H`, RustHound-CE `-H` (always LDAP on 389
with NTLM, which is how RustHound-CE logs in with a hash), Certipy, SCCMhunter,
RelayKing, MSSQLRelay and MSSqlPwner `-hashes :NT`, NetworkHound `--hashes`,
gpoParser `-H`, bloodyAD `-p :NT`, smbclient `--pw-nt-hash` - and PwnFlow's own
LDAP reads bind with NTLM using the hash (never a simple bind, which needs the
password). A module whose tool cannot log in with a hash - GhostSPN, and the
NetExec SSH, FTP and VNC checks - is left out of Default Enumeration and skipped
when run by hand, with the reason. The hash is scrubbed from previews, logs and
records like a password.

### Logging in with a Kerberos ticket

`--kerberos` logs in with the ticket cache in `KRB5CCNAME`; `--ccache FILE`
names one directly. Neither combines with `--password` or `--hash`. At startup
PwnFlow checks that the cache belongs to `--username` in the `--domain` realm and
holds an unexpired TGT, reads the domain controller's host name from its root
DSE, and requires that name to resolve on this host - Kerberos service
principals are host names. If it does not resolve, startup stops and prints the
line to add, for example to `/etc/hosts`. Unless `KRB5_CONFIG` is already set,
PwnFlow writes a `krb5.conf` under `results/<domain>/.kerberos/` that sends the
realm to the DC's address, and exports `KRB5CCNAME` and `KRB5_CONFIG` for the
tools.

NetExec runs with `-k --use-kcache --kdcHost <DC>`, RustHound-CE with `-k -f
<DC host>`, Certipy with `-k -no-pass -target <DC host>`, SCCMhunter with `-k
-no-pass`, NetworkHound, gpoParser and bloodyAD with `-k` against the DC host,
RelayKing with `-k --no-pass`, and PwnFlow's own LDAP reads bind with
SASL/GSSAPI. Modules that cannot use the ticket are left out with the reason:
the smbclient-based GPO evidence and registry-policy reads (smbclient does not
take the ticket cache), GhostSPN, the MSSQL tools, the NetExec SSH, FTP and VNC
checks, and the trusted-domain modules, which reach the other forest with NTLM.

### Logging in with a certificate

`--pfx FILE` (with `--pfx-pass` when the file is protected) logs in with a
certificate: at startup PwnFlow runs `certipy auth -no-hash` against the DC to
obtain a TGT through PKINIT, writes it under `results/<domain>/.kerberos/`, and
continues exactly as a `--kerberos` login with that ticket - the same checks, the
same tools, the same exclusions. The account's NT hash is not requested. PKINIT
needs a domain controller with a certificate for Kerberos authentication; when
the DC cannot do PKINIT, startup stops with Certipy's error.

### Running as several accounts

Run PwnFlow again with another `--username` (and its credential) against the
same domain: the results go into the same assessment, and every execution, run
and Finding sighting records the account. A Finding counts as no longer present
only when a later run **as the same account** stops reporting it, so a second
account that reaches less never retires what the first one saw, and the
"changes since the previous run" compare runs of one account. When two or more
accounts have run, the Findings view shows a one-line summary and the report
(`--report`) adds an *Account comparison*: the Findings only one account
currently sees - typically administrative access, sessions, SQL logins and
collected roast material - and how many every account shares.

## Security model

Passwords are read from a hidden terminal prompt, are never stored in SQLite or result metadata, and are redacted from command previews and credential-option arguments written to execution logs. Retained tool output remains evidence and may intentionally contain recovered material in the authorized original Finding/evidence views. NetExec currently requires its password argument for this operation; this unavoidable process-inspection limitation is documented here and the command is never passed through a shell. Use an isolated assessment host and restrict process visibility.

## Build and run

```bash
git clone git@github.com:Lmarkussen/PwnFlow.git
cd PwnFlow
./install.sh
make build
./bin/pwnflow --help
```

The development workflow is provided by the root `Makefile`:

```bash
make run ARGS="--target 198.51.100.10 --domain corp.example --username audituser"
make test
make check
make install PREFIX="$HOME/.local"
make uninstall PREFIX="$HOME/.local"
```

`make build VERSION=0.1.1` overrides the embedded version. `make clean` removes only `bin/`; it never removes assessment results or SQLite databases. `install.sh` in the repository root is the only dependency installer. It runs independently in a normal terminal on a supported distribution; PwnFlow never installs packages, invokes sudo, or shows an installer screen at runtime. The default invocation checks and installs **every** supported dependency: NetExec, RustHound-CE (including Cargo/build prerequisites when needed), Certipy for AD CS enumeration, the SCCM tooling SCCMhunter and PXEThief, and the network assessment tools NetworkHound and RelayKing. Existing functional tools are skipped, whichever name they are exposed under. `--with-netexec`, `--with-rusthound-ce`, `--with-certipy`, `--with-sccmhunter`, `--with-pxethief`, `--with-networkhound` and `--with-relayking` remain available as selective conveniences. Supported installation targets are Kali Linux, Arch Linux, Omarchy and CachyOS.

The standalone installer uses native sudo authentication only when a privileged operation is needed, scoped noninteractive APT/dpkg settings, and Cargo for RustHound-CE. It never installs, starts, or configures a service, and it leaves an existing BloodHound CE application untouched. Re-run `./install.sh` when adding tools; dependency detection is read-only inside PwnFlow and missing required dependencies show this command: `./install.sh`.

PwnFlow is a general-purpose framework: the target, domain, and credentials are supplied by the operator at startup, so any assessment configuration is accepted. PwnFlow holds no built-in scope and never substitutes a development value. What it validates is input shape and path safety - a target must be a plain address or host name rather than something that looks like a command option, and the domain must be a safe single path component - so unusual input cannot escape `results/`. Authorization for the assessment itself is the operator's responsibility. The test suite is fully offline: build/test/check targets never connect to assessment infrastructure.

The application root is resolved from the executable location (or the nearest `go.mod` during development), not the current working directory. Results are written to `results/<domain>/Enumeration/NetExec/`, with prior output under `history/`, and metadata in `enumeration.db`.

The browser presents NetExec by protocol and keeps its Credential Auditing and Credential Exposure categories. Network, SCCM, AD CS, and Active Directory present their registered modules directly, without an intermediary category or `N/A` protocol folder. LDAP and SMB remain separate protocol scopes, so their arguments are never mixed.

Offline RustHound ACL analysis and the structured findings storage API are
documented in [the artifact schema note](rusthound-artifact-schema.md). Findings
processing is explicit and read-only; it does not replace BloodHound CE's graph
analysis or automatically process partial artifacts at startup.

### Findings review

Press `F` to review persisted Findings without starting a module. The same
source-backed detail renderer is used by normal review and `--findings` mode.
Finding details preserve evidence provenance, `TECHNIQUES`, and `E — Original
Evidence`; recovered Kerberos material and other operator-authorized source
material remain available in their relevant detail screens. Critical Findings
are a read-only in-memory projection over those original Findings. The Critical
browser is hierarchical: `Critical Findings → Confirmed` or `Potential — Not
Verified → family → Finding`. It does not create database records or replace
specialist-category detail.

A Finding is **not re-observed** when the module that reported it has run
again later, completed and been analyzed without reporting it, or when that
module is no longer part of PwnFlow. Such Findings describe an earlier state of
the target, so the Findings view hides them from categories, counts and the
Critical projection and says how many are hidden. `H` on the category screen
shows them, marked "not re-observed" with their last-seen time; `H` again hides
them. Nothing is deleted: `--reset-findings` remains the way to clear history.

`R` on the category screen writes the same report as `--report` (below) and
shows its path in the status line, and `D` lists the changes since the previous
run (below).

**Search and object view.** `/` opens a search line: type words and press
Enter to list every Finding, in any category, whose title, affected or related
object, tool, type or listed object names contain all of them; `Esc` cancels.
`O` on a Finding lists everything about its affected object, matching the
forms one host or account takes across tools (`HOST`, `host.domain`, `HOST$`,
`DOMAIN\user`, `user@domain`). Evidence values are not searched, so a recovered
secret cannot be found by typing it.

**Changes since the previous run.** Every Default Enumeration batch is recorded
as a run. Once two runs have completed, the category screen summarizes what the
latest run changed: new conditions, conditions it resolved (seen in the
previous run, not re-observed now) and severity changes. `D` lists them, each
marked new, resolved or with its old and new severity; the report has the same
section. Conditions are matched by type, affected object and title, so an
overview Finding that is re-created every run is not reported as a change.
Aborted runs are not used as comparison points.

**Collection gaps.** For every module, the latest execution is checked: a
failure, timeout or abort, a completed NetExec run whose login the target
refused, collection errors recorded by AD Directory Settings, or a failed
Findings analysis makes it a gap. The category screen lists the gaps, and the
categories those modules feed are marked "incomplete": a missing Finding there
is not evidence that the condition is absent. Skipped modules and the optional
per-protocol authentication checks are not gaps.

`pwnflow --report [--format md|html] [--domain DOMAIN] [--dc-ip ADDRESS]` writes the stored
Findings as a Markdown report to `results/<domain>/reports/`, named with the
UTC generation time, and prints its path. It reads the database only and never
starts a module. The report holds a severity summary, the Confirmed and
Potential Critical paths with what was observed and what was not verified, and
a collection-gap section, and every Finding grouped by the same categories as
the Findings browser, each with the technique references shown under
`TECHNIQUES` in the detail view (write-ups such as The Hacker Recipes and
Misconfiguration Manager, the tools that perform the technique, and the MITRE
ATT&CK entry), with
evidence references relative to the results directory. Evidence JSON is not
copied: recovered secrets, such as GPP passwords, stay in the evidence store and
the original artifacts. Findings that were not re-observed are listed in an
appendix instead of the main sections. `--format html` writes the same content
as one self-contained HTML page with a table of contents and severity colors;
print it from a browser for a PDF. An existing report is never overwritten.

`Space` selection is registry-wide: a module selected in one tool family, category, or protocol stays selected while you navigate, and the modules pane header shows the running total. `Enter` runs only the highlighted module. `Ctrl+R` runs the selected eligible modules as a single batch, whatever scope is visible; an unavailable selection is reported and skipped rather than run. `Ctrl+A` runs the fixed Default Enumeration profile regardless of the family, category, protocol, focus, scroll position, or selection on screen; it never means “run the whole registry.”

`Ctrl+A` reports requested, eligible, authorization-required, skipped, executed, and analysis counts separately. It collects required values before execution and keeps credential-access, remote-admin, local-sudo, missing-input, and wider-scope entries visible with their reason. Declining a specific authorization continues the eligible remainder; it does not make the profile appear complete.

LDAP-based modules prefer LDAPS. NetExec LDAP modules therefore pass `--port 636`, which is how the installed NetExec selects `ldaps://` for its LDAP protocol, while its SMB modules keep their defaults. Certipy `find` passes `-ldap-scheme ldaps -ldap-port 636`, SCCMhunter passes `-ldaps`, and RustHound-CE passes `--ldaps`; none requires extra certificate configuration.

A domain controller without a certificate for LDAPS accepts the connection on 636 and then resets the TLS handshake, and every LDAPS-only tool would collect nothing. Before an LDAP tool starts, PwnFlow therefore completes one TLS handshake with the DC's LDAPS port (no bind, no credential; the answer is reused for five minutes). When the DC does not serve LDAPS, each tool switches to a protected alternative and writes an `[i] LDAPS is not served at …` line to its log saying which:

| Tool | Fallback when the DC serves no LDAPS |
|---|---|
| NetExec LDAP modules | LDAP on 389 with NTLM (`--port 636` dropped) |
| Certipy | `-ldap-scheme ldap -ldap-port 389`: NTLM with Certipy's default LDAP signing; `-no-ldap-signing` and `-ldap-simple-auth` are never passed |
| SCCMhunter | LDAP on 389 with NTLM and `-signing` (when the installed version offers it) |
| RustHound-CE | ADWS (`-t adws`, TCP 9389) when the build offers it and the port opens; otherwise LDAP on 389 with NTLM through `-H` and the NT hash derived from your password |

RustHound-CE's plain-LDAP password login is a simple bind that sends the password in clear text; PwnFlow never uses it. If neither ADWS nor NTLM is possible, the module fails and says why.

NetExec, Certipy and SCCMhunter exit 0 even when they never reached the directory. PwnFlow watches their output for the messages that mean that - NetExec's `LDAPs connection … failed` and outdated-workspace `Schema mismatch detected`, Certipy's `[-] Got error`, SCCMhunter's `Error connecting to LDAP server` - and records such a run as failed, quoting the line, so an empty artifact never reads as "nothing found". A NetExec run where any target logged in (`[+]`) is not failed because another target was unreachable; `Error retrieving TGT` (no Kerberos ticket for the assessment account, so no roasting happened) fails the run even after a login.

NetExec LDAP modules also pass `--kdcHost <DC>`. AS-REP roasting and Kerberoasting otherwise locate the KDC by resolving the realm name, which fails on an assessment host that does not use the domain's DNS.

PwnFlow runs NetExec with its own state directory, `~/.local/share/pwnflow/tools/NetExec/home` (`NXC_PATH`), unless you set `NXC_PATH` yourself. A NetExec you run by hand - often the distribution's older package - keeps `~/.nxc`, whose older workspace schema would otherwise stop PwnFlow's newer NetExec for whole protocols. The installer verifies NetExec against the same directory. PwnFlow's own certificate trust decisions apply to its Go LDAP preflight only: each external tool verifies - or, for its own historical reasons, does not verify - the domain controller's certificate on its own, and PwnFlow neither changes nor claims to change that.

NetExec coverage follows the installed executable protocol by protocol: LDAP, SMB, WINRM, WMI, MSSQL, SSH, FTP, RDP, VNC, and NFS, each with its own transport, credential and domain flags, its native enumeration commands, and the `-M` modules that protocol advertises. A module is registered under the protocol that advertises it - so a capability that SMB and WMI both offer appears once - and the registry is compared against `nxc <protocol> --help` and `nxc <protocol> -L` by a test, so a registration can neither name a module the build does not advertise nor drop one it does without a recorded reason. The retired BloodHound collection registration and the LDAP modules the build marks `[REMOVED]` are gone. `docs/netexec-inventory.md` records the full matrix, what each module needs, which duplicates were removed and what replaced them, and which parts ran against an authorized lab.

Capabilities are probed once, off the render path, and cached: navigation and Module Information never wait on `nxc`, and the probe sends no target and initiates no enumeration. A module the installed build cannot run shows `UNAVAILABLE` with the reason, and execution refuses it as well. A module that needs a value from you shows `INPUT-REQ` and asks for it, so being unconfigured never looks like being unsupported. A module that needs elevated rights **on the target** shows `ADMIN-REQ` with the specific right named in Module Information; the label never blocks a run, because a module can still produce a useful partial result without those rights. Available modules carry no suffix at all - there is no ready label. The current installed lab version was inspected as NetExec 1.5.1.

Modules that need a value only the operator can supply - a registry path, a search text, the user a group query should name - take it from `--module-options <registration>.<KEY>=VALUE`, repeatable:

```bash
./bin/pwnflow --target <target> --domain <domain> --username <user> \
  --module-options smb-reg-query.PATH='HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' \
  --module-options smb-reg-query.KEY=ProductName
```

Where a module has an obvious starting point PwnFlow supplies it - `groupmembership` defaults to the account you authenticated with, `smb-reg-query` to the registry key that names the operating system, `smb-wcc` to a report inside the assessment tree, and `daclread` to the read action - and your value always wins. An option key no registration uses is reported at startup instead of being silently dropped.

### Local sudo, and what PwnFlow does with it

Some tools need privileges the PwnFlow process does not have - PXEThief cannot craft its DHCP packets without `CAP_NET_RAW`. PwnFlow asks before the batch starts, in the amber confirmation, naming the modules that need it:

```
Default Enumeration includes tools requiring local sudo privileges (pxethief): PXEThief discovery requires
Linux raw-socket privileges (CAP_NET_RAW), which this process does not have.
Authenticate with sudo before starting? [y/N]
```

Only `y` approves. Approval releases the terminal through Bubble Tea's external-process handoff, so **sudo reads the password itself**; PwnFlow never receives, stores, caches, logs or forwards it. There is no `sudo -S`, no password in an environment variable or in `argv`, no temporary password file, no askpass helper, no passwordless sudoers rule, no capability handed to an interpreter, and no elevation of the whole PwnFlow process - a test walks the repository for exactly those patterns.

What the handoff leaves behind is sudo's own cached authorization, which has a lifetime (15 minutes by default) and, on a default sudo (`timestamp_type=tty`), is keyed to the terminal. PwnFlow therefore does not assume it lasts: before every privileged invocation it asks sudo, noninteractively (`sudo -n -v`), whether the cache is still valid. A valid cache is reused, so a batch with several privileged invocations prompts once. An expired one pauses the batch *before* that invocation and asks you to authenticate again; declining skips the privileged work - PwnFlow never retries a privileged tool unprivileged - and the rest of the batch continues. Sudo is never allowed to prompt from the background worker.

Local sudo is not the same thing as `ADMIN-REQ`, which describes rights **on the remote target or domain**. Approving sudo authorizes local elevation for the batch that asked; it does not authorize credential access, coercion, or any other operation, each of which keeps its own approval.

### Default Enumeration

`Ctrl+A` runs the fixed **Default Enumeration** profile, not the whole
registry. It includes the selected NetExec LDAP checks (DNS, obsolete operating
systems, SCCM, authenticated-user info, machine account quota, AS-REP and
Kerberos material, password attributes) and the selected SMB checks
(server information; logged-on users and registry sessions on every SMB host
NetworkHound confirmed, which also shows where the credentials are local
administrator; GPP/AWS/user
attributes, an SMB null-session check that sends no credentials, and whether the
Print Spooler and WebClient services answer on the domain controller), the
MSSQL enumeration (databases, logins, linked servers and impersonation grants
on every SQL Server NetworkHound confirmed on TCP/1433; skipped when none
answers; `MSSQL_ENDPOINTS` names exact hosts for a manual run), one
unfiltered Certipy AD CS discovery, RustHound-CE and its trusted-domain
collection (see below), the GPO registry settings read
(each GPO's Registry.pol and preference Registry.xml for LLMNR, NetBIOS, mDNS,
IPv6 and WSUS), the AD Directory Settings read
(dSHeuristics, an unauthenticated LDAP search, DNS zone ACLs), SCCMhunter,
PXEThief, the eligible Network assessments, and the Network Service Exposure
probe (Telnet, RDP without NLA, Redis, Elasticsearch, MongoDB, SNMP default
communities and IPMI, each asked once whether it answers without credentials).

RustHound-CE supplies password-not-required accounts, delegation, and who can
read LAPS and gMSA passwords, so the NetExec `password-not-required`,
`delegation`, `laps` and `gmsa` modules are not part of the profile: the
profile reports who can read a managed password instead of reading it. The
Certipy `-enabled` and `-vulnerable` views are subsets of the unfiltered find,
which already carries every ESC classification. All of these remain available
to run by hand. Remote-admin, credential
material, local-sudo, missing-input and wider-scope operations remain explicitly
gated; declined items are recorded and the eligible remainder continues.

Trusted domains are collected only when you name them. RustHound-CE's
collection of the assessed domain lists its trusts; the inbound and
bidirectional ones are domains whose DCs accept this domain's accounts.
Without `--module-options rusthound-ce-trusts.TRUSTED_DOMAINS=PARTNER.EXAMPLE`
(a comma-separated list, or `all`) the `rusthound-ce-trusts` step is skipped and
its output lists the domains it could collect, because another domain - often
another forest - is frequently outside the engagement. A named domain that is
not such a trust is refused. Each DC is located through the assessed DC's DNS,
and the collection uses LDAP on 389 with NTLM: a trusted forest's DC rejects a
simple bind with this domain's credentials. The trusted domain's results are
analyzed like the assessed domain's - its own users, groups, ACLs, delegation,
password policy and trusts.

The same setting brings in the AD CS discovery (`certipy-adcs-discovery-trusts`)
and the plain LDAP checks - nonsecure DNS zones, obsolete operating systems,
user info and descriptions, `userPassword` and `unixUserPassword` (`*-trusts`) -
against each collected trusted domain's DC, as the assessed domain's account.
Without `TRUSTED_DOMAINS` they are left out of the plan. Kerberoasting and AS-REP
roasting are not repeated there: their ticket requests would have to cross the
trust through Kerberos referrals; the RustHound-CE collection still reports the
trusted domain's roastable accounts. Findings from a trusted domain carry the
domain in their name, so a template or account that exists in both domains is
kept apart.

Masscan is deliberately excluded from this profile. Run it manually with
`Enter` after entering and approving its target and port inputs.

The protected profile contains exactly 58 modules (seven of them run only when a trusted domain is in scope). Its order is defined
explicitly in `internal/tui/plan.go`; GhostSPN (`ghostspn-audit`) immediately
follows Kerberoasting. This count and ordering are part of the assessment
workflow contract, not a documentation-only list.

### Network assessment: NetworkHound

NetworkHound (<https://github.com/MorDavid/NetworkHound>, Mor David) is installed as an upstream checkout with its own virtual environment under `~/.local/share/pwnflow/tools/NetworkHound`. It is distributed under a **non-commercial license**, so PwnFlow neither vendors nor redistributes its source: `./install.sh` fetches the upstream checkout and the runtime drives the installed copy.

Two capabilities are registered directly under Network, and the difference between them is the point:

| Module | What it does | Scope |
|---|---|---|
| **AD Network Topology** | Reads computer objects through the configured domain controller over LDAP, resolves their names through the same server, and writes BloodHound-compatible OpenGraph JSON | The domain controller only. NetworkHound's `--port-scan`, `--valid-http`, `--valid-smb`, `--ssl`, `--shadow-it` and `--networks` are not requested, so no discovered computer is contacted |
| **Scoped Network & Service Validation** | Runs the port and service validation against a network scope **you supply for that run** - CIDR blocks, address ranges and single addresses | Exactly the addresses you name. Nothing is derived from Active Directory, and no credential is passed, because NetworkHound's manual mode ignores the LDAP options |

The scoped scan asks for its scope before the batch starts (`INPUT-REQ`, answered with Enter or pre-set with `--module-options networkhound-scope-validation.NETWORKS=198.51.100.0/29`), validates it - a host name is refused, because a name would resolve to addresses you did not name - and appears in the plan approval list, so a global run never starts a network sweep on its own. `--valid-http`, `--valid-smb` and certificate detail (`--ssl`) are opt-in per option; the shadow-IT subnet sweep is not registered at all.

Each run writes into its own directory (`results/<domain>/Enumeration/NetworkHound/artifacts/<module>-<timestamp>/`), so no run overwrites another, and the files are tightened to owner-only after the tool writes them. Nothing is uploaded to a BloodHound server.

### Network assessment: RelayKing

RelayKing (<https://github.com/depthsecurity/RelayKing-Depth>, Depth Security) is installed the same way, as an upstream checkout with its own virtual environment under `~/.local/share/pwnflow/tools/RelayKing`. Its entry point prints its usage and then exits non-zero, which the installer and the dependency probe both accept, judging the tool by the options its help documents.

Two registrations cover the two ways the tool is meant to be used, both directly under Network:

| Module | Profile | Scope |
|---|---|---|
| **Relay Exposure Assessment (Targeted)** | `-vv --protocols smb,ldap,ldaps,mssql,http,https --threads 10 -o plaintext,json --proto-portscan --ntlmv1 --gen-relay-list <run>/relaytargets.txt`, with `--output-file <run>/relayking-scan` | The single host you configured, named at the end of the command. Reads the domain NTLMv1 policy through the domain controller; enumerates nothing else |
| **Relay Exposure Audit (Full Domain)** | The same profile plus `--audit` | Enumerates the domain's computers with your low-privilege credentials and contacts each one. It is held for an explicit approval, so a global run never begins a domain-wide scan on its own |

The detection profile is the one upstream recommends: signing and channel-binding checks for SMB, LDAP and LDAPS, HTTP/HTTPS authentication protection, MSSQL relay settings, the fast port pre-scan (`--proto-portscan`) and the domain NTLMv1 policy check (`--ntlmv1`). The protocols upstream still marks as work in progress - SMTP, IMAP, WINRM - are refused rather than presented as supported, and the protocol list is selectable per option (`--module-options relayking-target-assessment.PROTOCOLS=smb,ldaps`).

**Not registered, on purpose:** `--coerce` and `--coerce-all` make the target authenticate to a listener you would have to run, and `--ntlmv1-all` reads each host's registry with administrative rights. Those are attack and administrative operations, not exposure assessment, and they are not exposed as PwnFlow registrations. CIDR, range and target-file modes are excluded too: a registration scans the host or the domain it was configured with, never a scope assembled at run time.

Each run writes both reports and the relay target list into its own directory (`results/<domain>/Enumeration/RelayKing/artifacts/<module>-<timestamp>/`), owner-only after the tool writes them.

### Recovered credentials: correlation and validation

Two PwnTools modules under `Credential Auditing` take over where other tools leave off: credentials recovered elsewhere - Snablr's share findings, secretsdump or NetExec dumps, cracked hashcat results - are matched to the directory and, only when you ask, tested. Neither is part of Default Enumeration (`Ctrl+A`); both run only when you start them.

**Credential Correlation** (offline, contacts no host) asks for `SOURCES`, a comma-separated list of files, or `-` to reuse what was imported before. It recognises each file by its content:

| Input | How to produce it |
|---|---|
| Snablr credential export | `snablr find --db scan.db --credentials creds.json` (0600, values included) |
| secretsdump / NetExec dump output | the console output or `-outputfile` files (`.ntds`, `.sam`, `.secrets`); SAM accounts stay local to their host and are never matched to domain accounts |
| hashcat potfile | cracked Kerberoast/AS-REP and NetNTLM hashes become passwords for their account; cracked NT hashes become passwords for every stored account with that hash |
| manual list | first line `# pwnflow-credentials`, then `IDENTITY<TAB>KIND<TAB>SECRET` with KIND `password`, `nt-hash`, `aes256` or `aes128` |

Secrets are written to one place only: `results/<domain>/Credentials/store.json` (0600, directory 0700). Artifacts, Findings and reports name a credential by account, kind and source, never by value. The module matches the credentials to the newest RustHound-CE collection and reports, per directory account, who the credential belongs to, whether the account is enabled or privileged, and whether the password changed after the source was written (then the credential is probably stale). It also reports secrets shared by several accounts - including one local administrator NT hash on several hosts - and lists identities that match no directory account.

**Credential Validation** sends recovered secrets to the domain, so it is built to be safe for accounts:

- One Kerberos pre-authentication (AS-REQ) per credential, to the PDC emulator, only for the account the credential was found with. A secret is never tried for other accounts, and an account is not tried again once a secret worked. A password and its NT hash count as one secret.
- Before every attempt the account's `badPwdCount` is read from the PDC emulator, the only DC whose count is authoritative. The account is skipped unless `MARGIN` (default 2) attempts would remain below the lockout threshold afterwards. The threshold is the lowest of the domain policy and every readable fine-grained policy; when none can be read, one is assumed to lock out after `ASSUMED_PSO_THRESHOLD` (default 3; `none` disables the assumption).
- Disabled and locked-out accounts are skipped, and so are credentials whose account changed its password after every source was written (`INCLUDE_STALE=yes` tries them anyway).
- `ACCOUNTS` limits the run to named accounts, `DELAY` (default `2s-6s`) paces the attempts, and `PDC` names the PDC emulator's address when it does not resolve.
- Before anything is sent it asks for `CONFIRM`, showing how many attempts for how many accounts; only `yes` starts it.

Failed attempts count toward lockout and are logged by the DC (events 4768/4771). An NT hash is tested with RC4; a domain that refuses RC4 reports it as not testable rather than as wrong. Valid credentials become `credential_validated` Findings and join the attack paths: a validated credential of a privileged account is a path with no open prerequisite.

When a module needs a value that has no sensible default - the object whose DACL to read, the text to search computers for - pressing `Enter` (or `I`, to configure it without running it) opens an input prompt that explains the field and validates the answer. A value entered this way is used for the rest of the assessment and by any batch that includes the module, including a global run, which collects every value it needs before it starts rather than interrupting itself halfway. `Esc` during a prompt skips that one module and the rest of the plan still runs; `Ctrl+C` abandons the plan. Values live in the running session only, so they cannot reach another assessment, and automation can keep supplying them up front with `--module-options`.

PwnFlow is an enumeration and assessment framework, so the NetExec registry holds reads: directory, host, share, service, and configuration enumeration; the credential checks for each protocol; and the credential material a plain read exposes, which lives in `Credential Exposure` rather than `Enumeration`. AS-REP roasting and Kerberoasting are registered under LDAP in `Credential Auditing`: they use the directory protocol and your credentials, change nothing on the target, and write the crackable material into the assessment tree for you to audit offline - PwnFlow never cracks it, and it never runs them for you. Exploitation, vulnerability checks, coercion, relay execution, payload delivery, remote command execution, credential dumping that needs code execution, screen capture, and anything that configures a listener are not registered at all, so an enumeration scope cannot reach them even by accident.

Module Information explains a registration before you run it: the transport, the NetExec module or native flag, the options (yours and the defaults), and whether the target has to grant an administrator right.

Controls: Navigation uses `↑/↓` to select a row and `←/→` to change its value. Modules use `↑/↓`, `PgUp`/`PgDn`, `Home`/`End`, `Space` to select, `Enter` to run the highlighted module, `I` to fill in a value a module needs, `Ctrl+R` to run the selection, and `Ctrl+A` to run Default Enumeration; the module list scrolls with the selection, and its header reports the current window and total dynamically. While a prompt is open, `Enter` answers it, `Esc` skips that one module, and `Ctrl+C` abandons the plan. Output uses arrows, `PgUp`/`PgDn`, `Home`, and `End`. `Tab` cycles Navigation → Modules → Output; `Ctrl+W` opens the operator-controlled watcher; `Esc` closes it; `?` shows help; `Q` quits when idle.

## Development

```bash
go test ./...
go vet ./...
```

The LDAP preflight performs a real NTLMSSP bind with your credentials before the
TUI starts, and it never treats an open port as successful authentication.
Because domains may require LDAP signing/integrity — which an unsigned bind
cannot satisfy and which is reported as result code 8 — the preflight negotiates
the transport through `internal/ldaptransport`:

1. plain LDAP on 389, as before;
2. LDAPS on 636 when the server demands integrity or the plain endpoint cannot be
   reached — a TLS channel satisfies the signing requirement, so the same
   credentials bind;
3. StartTLS on 389, only when LDAPS itself is unreachable.

Wrong credentials are never retried: an authentication failure stops at the first
attempt instead of repeating invalid logins. Each attempt is bounded to one per
transport, and when every attempt fails the error explains the LDAP and LDAPS
attempts separately. Failures stay distinct — connectivity, TLS/certificate,
authentication, signing/integrity, protocol — so a signing requirement is never
reported as bad credentials. The transport that carried the bind is printed when
it was not plain LDAP. Certificates are verified against the normal trust store;
if the target's certificate cannot be validated, the opt-in
`--insecure-skip-verify` skips verification explicitly and is reported back,
rather than being applied silently. Simple-bind identities are normalized to the
UPN form `username@domain` when that mechanism is used.

### TLS identity for IP targets

Domain controller certificates normally carry the controller's DNS name, not an
IP SAN, so verifying a connection made to an address fails with "cannot validate
certificate for <ip> because it doesn't contain any IP SANs". PwnFlow separates the
two concerns: it always connects to the target you supplied, and it verifies the
certificate against a name it can justify for that address.

- A host name target is verified as given, with no lookups at all.
- An address target is resolved to its reverse DNS name. A candidate is only used
  when it is a valid host name, sits inside the AD domain you supplied, and
  resolves forward back to that same address. Candidates are normalized and
  ordered, so the choice does not depend on resolver order.
- Nothing else is consulted: no SRV records, no sibling controller, no
  certificate-advertised name. A reverse record on its own is never treated as
  proof of identity, and no name is ever invented.
- If no name can be confirmed, the connection address is verified instead and the
  failure says so, naming the address and what discovery found.

The connection destination never changes because of discovery, and verification
is never disabled to make a mismatch go away. Trust is a separate problem: if the
DC certificate is issued by an internal CA that Kali does not trust, discovering
the host name does not fix the chain, and the diagnostic says which of the
following applies — missing IP SAN, certificate not valid for a name, unknown
issuing authority, expired certificate, failed TLS handshake, or a refused bind.
`--insecure-skip-verify` remains the explicit, operator-approved escape hatch for
lab testing and is reported whenever it is in effect.

### Certificate trust decisions

A chain that does not reach a trusted authority is a trust problem, not an
identity problem, so PwnFlow asks rather than guessing. When the presented
certificate is signed by an unknown authority — and only then — startup shows the
certificate and offers three choices:

```
[!] The certificate presented by <target> (<identity>) is not trusted:
      Subject:   CN=domain controller
      Issuer:    CN=Lab Issuing CA
      Valid:     <notBefore> .. <notAfter> (N days remaining)
      SHA-256:   AA:BB:CC:…
      Problem:   x509: certificate signed by unknown authority
    [t] trust and remember this certificate for this target
    [s] accept this certificate for this session only
    [r] reject and exit (default)
```

- An affirmative answer that is not given is a rejection: an empty line, end of
  input, an unrecognised answer, or a run without an interactive terminal all
  refuse the certificate, and a non-interactive run is told to re-run in a
  terminal or to use `--insecure-skip-verify` deliberately.
- `t` stores non-secret metadata — target, certificate identity, SHA-256
  fingerprint, subject, issuer, expiry — in
  `$XDG_CONFIG_HOME/pwnflow/trusted-certificates.json` (or
  `~/.config/pwnflow/trusted-certificates.json`), created `0600` inside a `0700`
  directory. Credentials are never part of a decision or the store.
- An approval is scoped to the target and certificate identity and matched by
  fingerprint, so the same controller is not asked again; a certificate that has
  changed since it was approved triggers a fresh decision instead of being
  accepted silently. `s` accepts for the current run only.
- Approving an unknown authority can never approve a bad certificate. Host name,
  validity window, and server-auth usage are verified before the question is
  asked, so an expired, wrongly named, or client-only certificate is refused
  outright without an offer to trust it.
- Nothing is written to Kali's CA store, no sudo, APT, or installer is invoked,
  and standard chain verification stays the preferred path: a certificate the
  host already trusts connects without any prompt.

### BloodHound CE and RustHound-CE

PwnFlow registers NetExec BloodHound capability metadata separately from the
BloodHound CE application and from RustHound-CE. BloodHound CE is the separate
graph application used to import and visualize collected directory data; the
standalone installer does not install, start, or configure it, so install
BloodHound CE with its official application procedure and keep it bound to a
local interface. An existing BloodHound CE installation is still detected
read-only (Debian package `bloodhound`) and keeps working for importing
RustHound-CE output. The retired `--with-bloodhound-ce`,
`--with-bloodhound-python`, and `--with-bloodhound` flags now stop with an
explanation instead of running; the installer no longer manages these
components in either direction.

The NetExec BloodHound collection module is no longer registered: its
collection methods may contact hosts beyond the authorized DC, so it is absent
from the registry rather than present and disabled. AS-REP Roasting and
Kerberoasting remain registered under NetExec → Credential Auditing → LDAP, but
their sensitive artifact workflows are disabled. No ticket material is written
to ordinary enumeration logs, and PwnFlow does not crack or automatically reuse
credentials. PwnFlow checks `bloodhound-ce-python` and the
legacy `bloodhound-python` as exposed command names only for read-only
detection; the installer does not install either collector.

RustHound-CE is the supported BloodHound CE collector. Request it explicitly
with `./install.sh --with-rusthound-ce`; the installer checks Cargo,
the required local build dependencies, and operator consent before running
`cargo install rusthound-ce`. Existing functional installations are preserved.

The PwnFlow module under Active Directory always passes
`-c LdapOnly` together with the target and domain supplied to PwnFlow at startup
(`-d <domain> -i <target> --ldaps`), so the CLI's default `All` collection is
never selected, the command always matches the operator's configuration, and
the collection runs over LDAPS on port 636 (ADWS or NTLM LDAP when the DC serves
no LDAPS, as described above). JSON
artifacts are written to
`results/<domain>/Enumeration/RustHoundCE/artifacts/<run timestamp>/` so a later
run never overwrites an earlier one, while the sanitized terminal log stays
separate under `results/<domain>/Enumeration/RustHoundCE/`. Execution history
keeps status, exit code, artifact path, and a redacted error summary only.

RustHound-CE 2.5.25 accepts the LDAP password only as a command-line value.
That native `-p` argument is used for this private single-operator lab, by
operator decision; the password therefore exists briefly in the collector's
process arguments, exactly as NetExec's does. It is never rendered in the
Module Information command preview (`-p [REDACTED]`, and the same for
`--ldappassword`, `-H/--hashes`, and `--pfx-pass`), never streamed to the
output pane or the persisted log (the runner redacts by value, so both flag
forms are covered), never stored in SQLite or the execution history, and never
appended to an error message. No credential is committed to Git.

RustHound-CE starts with everything else: `./bin/pwnflow --target <target>
--domain <domain> --username <user>` is the whole workflow, with no launcher
wrapper, no root privileges, no network namespace, and no firewall configuration.
Once the collector is installed the row carries no status suffix, and Enter runs
it against the target and domain you supplied. Rows only carry a suffix when
there is something to say: `ADMIN-REQ` when the module needs elevated rights on
the *target*, and `UNAVAILABLE` when it cannot run at all.

`-c LdapOnly` plus your chosen target and domain narrow what the collector asks
for; they are **not** a network boundary, and Module Information says so
explicitly (`Network scope: LdapOnly against the supplied target; not
kernel-enforced`). In particular, name resolution follows the host resolver and
LDAP referrals are RustHound's own behaviour, so nothing here claims that a
collection cannot reach beyond the target you named. Treat the module as an
operator-scoped collector whose authorization you own.

Cargo performs every install build in a temporary directory under `TMPDIR`, and
Kali mounts `/tmp` as a tmpfs sized at roughly half of RAM — too small for
RustHound-CE's optimized release build. The installer therefore builds in
`$HOME/.cache/pwnflow/cargo-tmp`, reports that directory and its free space
before compiling, and refuses to start a build when the filesystem has less
than 2 GiB free. An explicitly configured `TMPDIR` is used when it is a writable
directory with enough room and is never replaced silently; when it is unusable
the installer stops and explains how to correct it.

### SCCM discovery and PXE testing

SCCM is a tool family of its own: **SCCM** directly carries SCCMhunter and
PXEThief. Install them with `./install.sh --with-sccmhunter` and
`./install.sh --with-pxethief`, or run `./install.sh` to check and install
everything. Both are source checkouts with their own virtual environment under
`$PWNFLOW_TOOLS_DIR` (default `~/.local/share/pwnflow/tools`), and PwnFlow invokes
that environment's interpreter by path, so **no virtualenv activation is needed** in
Bash, Zsh, or Fish.

PXEThief is pinned to `pull/11` (`8ca8a79`, AES-256 media variable support), not the
default branch. The installer clones the repository, fetches
`pull/11/head:pr-11`, checks that branch out, records the revision, and reuses an
already-verified checkout rather than reinstalling it. If the pull request cannot be
fetched, the installer reports the git error and never substitutes another revision.

**SCCMhunter** runs `find` and then `show -all` over LDAPS (signed NTLM LDAP when the DC serves no LDAPS) against the domain
controller supplied to PwnFlow, reads the tool's own database for structured records,
and stores what it found — address, host name, SCCM role, and provenance — in the
assessment's SQLite history, scoped to the assessment domain. Each run gets its own
isolated data directory, so a run never reads another assessment's results, and the
Module Information pane reports the stored endpoint count by role.

**PXEThief** resolves that endpoint list when it runs, so selecting both modules and
pressing `R` discovers first and probes afterwards. With no usable endpoint stored,
Default Enumeration records PXEThief as awaiting SCCMhunter discovery and does not
broadcast. An explicitly approved manual PXEThief run may use mode 1, which
**broadcasts a DHCP discover on the local network** and follows the PXE server it
finds; mode 1 also honours the
operator's own `settings.ini`, including its automatic blank-password exploitation
setting, so it is only ever an operator-initiated action. With endpoints stored, one
`pxethief.py 2 <address>` invocation runs per endpoint — separately, never combined,
and a failure on one endpoint does not stop the others.

Results are kept apart: discovery output and preserved tables under
`results/<domain>/Enumeration/SCCMHunter/`, and one directory per endpoint under
`results/<domain>/Enumeration/PXEThief/`. Endpoints that resolve outside the
assessment domain, or that have no usable address, are never probed, and the
addresses in the list are not a network boundary.

PXEThief crafts DHCP packets with Scapy, so it needs **Linux raw-socket privileges**
(`CAP_NET_RAW`) in the process that runs it. PwnFlow reports whether the capability is
present in Module Information and, when it is missing, names it in the failure
summary instead of leaving you with a Python traceback. It never elevates itself: the
virtual environment's interpreter is a link to the system Python, so granting the
capability to it is not an option PwnFlow offers. When you intend to use PXEThief,
give the session the capability explicitly and only for as long as you need it:

```bash
sudo setpriv --ambient-caps=+net_raw --inh-caps=+net_raw ./bin/pwnflow \
  --target <DC> --domain <domain> --username <user>
```

That runs PwnFlow with the one capability, not as root: no systemd unit, no network
namespace, and no firewall change are involved, and a normal `./bin/pwnflow` start is
unaffected. If you prefer per-command elevation, run the PXEThief invocation yourself
under `sudo` with a rule scoped to that exact interpreter and script; PwnFlow will
keep using the unprivileged interpreter and report the requirement rather than
elevating on its own.


### AD CS enumeration with Certipy

Certipy's AD CS tool is registered directly under AD CS as three
read-only modules: **AD CS Discovery** (`certipy find`), **Enabled Certificate
Templates** (`find -enabled`), and **Potentially Vulnerable Certificate
Templates** (`find -vulnerable`). Kali's `certipy-ad` package and a pipx
installation of the same tool are both detected, and whichever is found has to
report the AD CS tool's own banner and document the arguments PwnFlow passes
before it is accepted; an unrelated program that happens to be called `certipy`
is reported instead of being run.

Request the dependency explicitly with `./install.sh --with-certipy`, which
installs or reuses the `certipy-ad` package. The installer simulates the APT
transaction and asks for confirmation before applying it, never upgrades or
replaces a Certipy that is already installed but unusable, and reports the
result in the installation summary.

Every module passes the target, domain, and credentials supplied to PwnFlow at
startup. Certificate authorities, templates, and their configuration are read
over LDAP, while Certipy's CA registry and Web Enrollment checks remain enabled
so explicit CA-level conditions such as ESC8 are preserved. No member-machine
collection is requested. The transport is LDAPS (`-ldap-scheme ldaps
-ldap-port 636`) - signed NTLM LDAP on 389 when the DC serves no LDAPS - and is
never downgraded to unsigned LDAP, which is the
condition a signing-requiring controller would otherwise reject. The pinned flags
express the intended scope; DNS resolution and LDAP referral handling remain
Certipy's own behaviour, and Module Information states that they are not a
network boundary.

Certipy's native `-u`/`-p` credentials are used for this private
single-operator lab, by operator decision, so the password exists briefly in the
collector's process arguments exactly as NetExec's does. It is redacted from the
Module Information preview, from streamed output and persisted logs, and from
the SQLite execution history, where only status, exit code, artifact path, and a
redacted error summary are recorded. JSON and text reports are written to
`results/<domain>/Enumeration/Certipy/artifacts/<run timestamp>/` with a
per-run prefix, so a later run never overwrites an earlier one, and they stay
separate from the sanitized terminal log under
`results/<domain>/Enumeration/Certipy/`.

## Emergency terminal recovery

If an older or unresponsive PwnFlow process traps the terminal, use another
shell or SSH session to stop only that process:

```bash
pkill -TERM -x pwnflow
```

If the shell still appears corrupted after the process exits, restore the
terminal with `stty sane` or `reset`. In tmux, `Ctrl+B`, then `D` detaches the
client; PwnFlow does not change the tmux prefix or install tmux keybindings.

### Specialist dependency repair

Run `./install.sh` without flags to verify or install every supported dependency. Kali Linux, Arch Linux, Omarchy and CachyOS are supported. The installer reads `/etc/os-release`, reuses the same pacman path for Arch Linux, Omarchy and CachyOS, and uses APT on Kali. `ID=cachyos` is accepted with or without `ID_LIKE=arch`; unknown distribution IDs remain unsupported even when `ID_LIKE` includes `arch`. The default run also checks Go against `go.mod` and Make for the documented build. Missing Go and Make are installed from the distro repository; an older existing Go is left in place and must be updated by its owner.

Cargo/Rust and native build packages are required when RustHound-CE needs building; on Arch they are also installed if NetExec must be built from its upstream source. Python 3 with `venv`, pipx, and Git are checked and installed only when a selected tool needs them. Python tools use pipx or per-checkout virtual environments, avoiding system-wide pip installs. Package installs use sudo only for package-manager operations and require confirmation. Re-running the installer reuses working tools and reports failures with a nonzero exit status. On Arch, package resolution uses the current sync database; if it is stale, run `sudo pacman -Syu` and rerun the installer.

The specialist Python tools use isolated pipx environments; the installer also
checks `~/.local/bin` so PwnFlow can resolve them from a normal noninteractive
launch. A failed specialist does not prevent later specialist attempts; the
final summary reports every outcome and exits nonzero if any selected attempt
failed. Live relay, SQL command execution, SCCM client registration, and GPO
Neo4j enrichment remain outside automatic execution.

### Network assessment: Masscan

Masscan is registered directly under **Network** and is manual-only: global `A`
(Default Enumeration) skips it because it is an active raw-packet scan. Press `Enter` on
Masscan to open the normal orange input flow and enter one IPv4 target, CIDR, or
explicit IPv4 range. The port list below is fixed and is not an interactive input:

`21,22,23,25,53,80,110,111,135,139,389,443,445,593,623,636,993,995,1433,1521,1723,2049,2083,2086,3306,3389,5000,5432,5601,5985,5986,6379,8000,8008,8080-8090,8181,8443,8444,8888,9000,9090,9200,9443,10000,27017`

PwnFlow validates the requested target syntax and shows the fixed rate of 4000
packets per second before the existing local sudo preflight. A manually entered
target does not require `AUTHORIZED_SCOPE`; when that optional restriction is
configured, the target must remain inside it. Configure it, for example, with
`--module-options masscan.AUTHORIZED_SCOPE=198.51.100.0/24`. Optional exclusions
can be supplied with `masscan.EXCLUDE`. Masscan always uses the existing local
sudo approval and timestamp flow; PwnFlow never stores the sudo password.

Each run writes the original grepable output to
`results/<domain>/Enumeration/Masscan/artifacts/<timestamp>/masscan.log` and
keeps the execution transcript in the normal module artifact. Open ports are
shown as Network observations under **Port Discovery**, not as vulnerabilities.
No live scan is performed by installation or dependency checks.

### Findings history reset

To remove derived Findings history for one assessment while preserving the
original result artifacts, stop PwnFlow and run the deliberately confirmed
maintenance command from the project root:

```bash
./bin/pwnflow --target TARGET --domain DOMAIN --username MAINTENANCE_USER \
  --reset-findings --confirm-reset-findings
```

This clears findings, evidence links, and queued analysis jobs for that
assessment only. It does not require a password or LDAP connection, and it
does not delete executions, configuration, schema metadata, or raw evidence.
Create and verify an external database backup before using it.


### NetExec upstream updates

The default installer and `./install.sh --with-netexec` always check the primary
development branch of [official NetExec](https://github.com/Pennyw0rth/NetExec)
using `git ls-remote --symref ... HEAD`. The installer reports the branch,
latest SHA and requested SHA. This tracks development HEAD, not the latest
stable release tag. Distribution release labels can match upstream while
containing different module sets; they are not revision identity.

Installation uses a PwnFlow-managed Python virtual environment, equivalent in
isolation to pipx. Existing Git and Python/venv prerequisite handling is reused;
Arch, Omarchy and CachyOS retain their existing compiler/Rust prerequisite path.
There is no system-wide pip install and no replacement of APT/pacman files.
Other tools' installation methods are unchanged.

A candidate is installed from the official Git URL at the exact resolved commit
in `NetExec/versions/<SHA>.<unique-id>` under the configured tools root. Python
package `direct_url.json` must identify the official repository, Git VCS and
exact commit. The candidate executable is invoked by its own full path for
`--help`, `--version`, and `nxc <protocol> -L` for SMB, LDAP and MSSQL; every
NetExec module PwnFlow runs (`PWNFLOW_NETEXEC_MODULES` in `install.sh`, kept equal
to the module registry by a test) must be listed and not marked `[REMOVED]`. A
version string alone is insufficient. A listing that only reports an old NetExec
workspace database schema is warned about and that protocol is skipped, since
it is local state rather than a missing module.

Upstream currently intentionally exits with status 1 after printing its valid
version banner. The installer reports this compatibility note and accepts only
that known informational form, plus successful startup/module discovery and
verified Git provenance. Empty/error output and other failed version exits
remain failures. The installer does not claim that upstream returned zero.

Only a verified candidate is activated by atomically switching
`NetExec/current`. Existing generations remain available for diagnosis/rollback;
failed candidate directories are removed. A verified current revision is reused
without reinstalling. An existing official pipx environment at the desired
commit can be adopted through the same managed selection without creating a
duplicate environment. A failed update leaves the previous selection intact,
returns a nonzero installer status and records a visible update warning. A
failed first installation does not activate a half-built executable or silently
select an older PATH version. Upstream unreachability fails the latest check;
it never causes an installed tool to be labeled current without comparison.

Runtime selection, shared by dependency checks, capability probes, manual runs,
automatic batches and Spider Plus, is:

1. `PWNFLOW_NETEXEC`, if configured as an absolute executable path.
2. The managed `NetExec/current/bin/nxc` under `PWNFLOW_TOOLS_DIR`,
   `$XDG_DATA_HOME/pwnflow/tools`, or `~/.local/share/pwnflow/tools`.
3. Existing executable discovery only when no explicit or managed selection exists.

A broken explicit override, broken managed link, or failed first managed update
blocks fallback. A retained verified installation after a failed update reports
the warning in dependency details. Module Information displays the probed
executable, and the installer prints the selected path and exact revision.
Capability caches are refreshed when the selected environment changes.

Use an absolute tools root if customizing it. The installer and application must
run as the same user with the same `PWNFLOW_TOOLS_DIR`/`XDG_DATA_HOME` settings.
An explicitly configured executable is preserved; if it cannot verify at the
requested official revision, the installer fails and asks you to update that
override or unset it. It never silently activates another executable behind the
override. Normal terminal `nxc` may still resolve to `/usr/bin/nxc`; invoke the
printed selected path directly when comparing results with PwnFlow.

For a pinned source deployment:

```bash
PWNFLOW_NETEXEC_REVISION="<full-official-40-character-commit-sha>" ./install.sh --with-netexec
```

Omitting the variable returns to latest upstream tracking. The source SHA is
pinned; dependency resolution still follows upstream's dependency constraints,
so this is not a claim of a fully locked transitive Python environment.

For missing modules, compare the printed revision and executable with the
output of `<selected-executable> smb -L`, then rerun the installer. Keep startup,
version, module-listing and metadata failures distinct. If an old NetExec
workspace database prevents discovery, the listing failure is reported rather
than interpreted as proof that a module does not exist. Do not delete assessment
or workspace data merely to make verification pass. A network connection is
required to establish latest upstream status, even for a repeated or pinned run.
