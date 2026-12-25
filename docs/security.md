# Security controls

What protects ConnGuard itself. Reports of vulnerabilities: [SECURITY.md](../SECURITY.md).

ISO/IEC 27001 certifies the management system of an organisation, not a program. The
last column names the Annex A controls a deployment of ConnGuard gives evidence for;
[Operator](#operator) lists what stays with whoever runs it.

## OWASP Top 10:2025

| Category | Control | ISO 27001:2022 |
| --- | --- | --- |
| A01 Broken Access Control | One decision per request before anything reaches the site; paths are compared in every spelling for a block and in the plain one for a pass; roles `admin`, `viewer`, `metrics` with an optional expiry; site and web interface on separate listeners | A.5.15, A.5.18, A.8.3 |
| A02 Security Misconfiguration | A setting with an error stops the start or keeps the old settings; web interface on loopback only; CSP, `nosniff`, `X-Frame-Options`, HSTS (in [WAF mode](waf.md#requests) from the site); systemd sandbox | A.8.9 |
| A03 Software Supply Chain Failures | Lock files, `--locked` builds, hashed Python requirements, actions pinned by commit; advisories checked weekly; the eBPF program and the WebAssembly module are rebuilt and compared in CI | A.5.21, A.8.8, A.8.19 |
| A04 Cryptographic Failures | TLS 1.2 and 1.3 by rustls; HMAC-SHA256 with a purpose in each message, compared in constant time; keys from the system's generator, files of mode `0600`, a damaged key is an error | A.8.24 |
| A05 Injection | No shell, SQL or templates with visitor data in the service; text of a report is cut and escaped; control characters are taken out of log lines | A.8.26, A.8.28 |
| A06 Insecure Design | Client reports can only raise a score; limits per address and in all, for connections, requests, memory and time | A.8.6, A.8.27 |
| A07 Authentication Failures | Tokens of 256 random bits, kept as SHA-256, sent in a header and not in a cookie; clearances bound to host name, User-Agent and epoch | A.5.17, A.8.5 |
| A08 Software or Data Integrity Failures | Signed, single-use authorizations and codes; settings are replaced atomically, with 100 versions and their authors | A.8.32 |
| A09 Security Logging and Alerting Failures | Sign-ins, refused tokens, changes and exports in the journal; events, Prometheus counters, a JSON log for a SIEM | A.8.15, A.8.16 |
| A10 Mishandling of Exceptional Conditions | Without evidence nobody is admitted; a failed vital task ends the process and systemd starts it again; a parser's panic does not end the capture | A.8.26 |

## MITRE ATT&CK

| Technique | Control |
| --- | --- |
| T1190 Exploit Public-Facing Application | Rust, `unsafe` only for system calls; user without login, five capabilities at most, system call filter, read-only program |
| T1499 Endpoint Denial of Service | limits per address with a smaller share under load; bounded tables; deadlines for headers, bodies and idle uploads; proof of work that rises with demand |
| T1498 Network Denial of Service | XDP drop of addresses that flood over completed connections; QUIC address validation under load. Not covered: SYN and volumetric floods from many addresses |
| T1539 Steal Web Session Cookie, T1550.004 Web Session Cookie | clearance is `Secure; HttpOnly`, short with a separate verifier, and revoked by `epoch`. It can be reused with the same User-Agent |
| T1110 Brute Force | 256-bit tokens and keys; `limit` rules for the site's own login |
| T1557 Adversary-in-the-Middle | TLS, HSTS (in [WAF mode](waf.md#requests) from the site); the relay timing of a [reverse proxy between visitor and site](detection.md) |
| T1552.001 Credentials In Files | service files `0700`, TLS key through `LoadCredential=`, no secrets in arguments or logs |
| T1195 Supply Chain Compromise | see A03 |
| T1068 Exploitation for Privilege Escalation | `NoNewPrivileges`, no setuid, no new namespaces, no writable and executable memory |

## Checks

| What | With |
| --- | --- |
| Dependencies | `cargo audit` in the root and in `connguard/`, `pip-audit -r integrations/nginx/requirements.txt` |
| Rebuilt artefacts | `connguard/ebpf/build.sh`, `connguard/pow/build.sh`, then `git diff --exit-code` |
| Shell | `shellcheck -S warning connguard/deploy/*.sh integrations/*.sh` |
| Tests | [CONTRIBUTING.md](../CONTRIBUTING.md) |
| Sandbox on the host | `systemd-analyze security connguard` |
| TLS on the host | `testssl.sh https://shop.example.com` |

## Operator

| Task | ISO 27001:2022 |
| --- | --- |
| SSH with keys, one account per person; updates of the system and restarts | A.5.16, A.8.2, A.8.8 |
| Review `admin-users.json`; give tokens an expiry; remove those of leavers | A.5.18 |
| Back up `/var/lib/connguard` encrypted: it holds the HMAC key | A.8.13, A.8.24 |
| Send the journal and `CONNGUARD_EVENT_LOG` to another host; set a retention period: ConnGuard limits both logs by size, not by age | A.8.10, A.8.15 |
| Alert on `connguard_settings_refused`, `connguard_events_lost_total` and restarts | A.8.16 |
| Synchronize the clock: clearances and authorizations depend on it | A.8.17 |
| Adapt the privacy notice to what is logged | A.5.34 |
| Rotate: `fp_secret.key` by deleting it and a restart (every clearance ends), tokens by `--admin-user NAME` | A.5.17 |
