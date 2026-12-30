# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] — 2026-12-30

### Security
- **Audit-log redaction tokens are now keyed (#101).** Secrets were logged as
  the first 8 hex characters of an unsalted SHA-256, so anyone holding the log
  could identify weak passwords from a wordlist. Tokens are now `hmac:<8hex>`,
  keyed with `~/.kalimcp/redaction.key` (created `0600` on first use).
  **Format change:** log consumers matching `sha256:` must also accept `hmac:`.
  Existing log lines are not rewritten; protect or rotate older logs.

### Added
- `python -m kalimcp.audit` prints the token for a secret typed at a hidden
  prompt, so an operator can still confirm which credential a log line used.

### Fixed
- `revshell_exec` and `pivot_send` no longer fail with `BrokenPipeError` when
  the process has died; they return `alive: false` and the remaining output
  (#102).

### Changed
- Documented every deliberately ignored exception and removed dead code flagged
  by CodeQL; updated the pinned GitHub Actions and dev dependencies (#103).

## [1.0.2] — 2026-12-30

### Fixed
- **`zap_baseline` only returns alerts from its own run (#94).** ZAP now writes
  to a per-run file that is moved to `report_path` once parsed. Previously a
  failed or timed-out scan could return an earlier report's alerts as the
  current target's, and concurrent scans could read each other's. When a run
  produces no report, `parsed.report_path` is now `""` and any earlier report
  is left untouched.

### Security
- **Cleared the 74 open Dependabot alerts against `uv.lock` (#95)** by upgrading
  the flagged packages, and raised the runtime floor to `mcp>=2.2.0`, the first
  release with the MCP SDK advisories fixed.
- Dependabot now uses the `uv` ecosystem so `uv.lock` stays maintained; the
  previous `pip` setting never updated it.

## [1.0.1] — 2026-12-30

### Security
- **`zap_baseline` confines `report_path` to `~/.kalimcp/reports` (#92).** The
  path was passed unchecked to ZAP's `-quickout` and then opened by the server,
  so an MCP client could overwrite, or read back alerts from, any file the
  server process could access. Paths are now canonicalised (symlinks and `..`
  included) and rejected before ZAP launches if they fall outside that
  directory. **Behaviour change:** the default report moves from
  `/tmp/kalimcp_zap_report.json` to `~/.kalimcp/reports/kalimcp_zap_report.json`,
  and absolute paths elsewhere (e.g. `/tmp/r.json`) now return an error.
  Thank you to TianYu (@TianYu-0829) for finding and reporting this.

### Changed
- **Adopt MCP revision `2026-07-28` (the stateless revision) via the `mcp` 2.x
  SDK** (`mcp>=1.0.0` → `mcp>=2.0.0,<3.0`). `FastMCP` → `MCPServer`; the tool
  registrations and every tool's behaviour are unchanged, and a v2 server still
  serves 2025-era clients from the same process. KaliMCP uses the SDK's own
  `mcp.run()` stdio transport, so no transport code changed. Verified against
  `mcp-conformance` 0.2.0 (17 contracts passing, 1 skipped — KaliMCP tags
  untrusted tool output rather than flagging injection in its own inputs, so
  `expect.injection` is intentionally unset).

## [1.0.0] — 2026-06-28

First stable release. Rolls everything since 0.9.0 into a 1.0 baseline: the
verified at-rest/audit hardening (#52, #53), the reverse-tunnel pivots
(Chisel + Ligolo-ng), the pentest gap-coverage phase (25 tools), and the
tool-scoped auto-record / Responder-default / image-variant work. The
no-authorization-gate design holds throughout — the audit log and the
non-blocking `out_of_scope` warning remain the only accountability. SemVer
from here is patch-per-merge unless a change adds a feature (minor) or breaks
compatibility (major).

### Fixed — at-rest hardening & audit redaction (verified review #52, #53)

The two findings from `FINDINGS.md` that survived line-by-line verification
(every other item in that external review was false, fabricated, or already
fixed). Both are Low–Med, neither was a genuine CRITICAL.

- **Audit log no longer fabricates a "secret" from a blank flag value (#52).**
  `redact_argv`'s flag paths (`--flag=` and `-flag ''`) hashed an *empty*
  value into `sha256:e3b0c44298…` — the well-known empty-string digest —
  manufacturing a fake credential in the forensic log and erasing the signal
  that a blank value was actually passed. The flag paths now skip the empty
  value while still redacting short-but-real secrets (the 1-2 char safety net
  the by-value path can't provide is preserved).
- **Credential material is owner-only at rest, with no create-then-chmod
  window (#53).** Sensitive writers (`creds.jsonl`, loot blobs + manifest)
  previously created the file world-readable, then chmod'd to 0600 — a TOCTOU
  gap under a loose umask. `findings.jsonl` (which receives secretsdump
  `nthash`/`lmhash` via auto-record) was *never* tightened at all, and the
  engagement dir wasn't `0700`. All sensitive files are now created `0600` at
  `os.open` time via owner-only append/write helpers (mirroring `audit.py`),
  legacy looser files are tightened best-effort, and engagement dirs are
  `0700`. Plaintext-at-rest stays intentional (documented operator loot cache).

### Added — reverse-tunnel pivots (Chisel + Ligolo-ng)

A second-source (Perplexity) cross-check of the common pentest toolset
confirmed coverage was complete except for dedicated reverse-tunnel pivots —
the "no SSH on the target, drop a small binary and tunnel back" case that
`socks_start` (SSH dynamic SOCKS) can't cover.

- `pivot_start` / `pivot_send` / `pivot_poll` / `pivot_stop` / `pivot_list` —
  start a **Chisel** server (`chisel server -p <port> --reverse`) or a
  **Ligolo-ng** proxy (`ligolo-proxy -selfcert -laddr 0.0.0.0:<port>`) the
  target connects back to. Long-running listeners on the persistent-process
  model (like the capture tools); `pivot_send` drives Ligolo's interactive
  console (`session` / `start`). Each `pivot_start` returns an `operator_hint`
  — the client/agent command to run on the target. No auth gates; list argv.
- Dockerfile: both are Go binaries, built in the `gobuilder` stage
  (`jpillora/chisel`, `nicocha30/ligolo-ng/cmd/proxy` → renamed `ligolo-proxy`)
  and copied into the runtime — the Go toolchain still never ships.

### Fixed — correctness (adversarial CLI review of the new wrappers)

Self-review of the gap-coverage wrappers against the real tool CLIs found
three silent-failure bugs the (self-consistent) argv unit tests couldn't:

- **radare2** (`r2_analyze`): `r2 ... -- <path>` analyzed an empty buffer —
  in radare2 `--` means "open no file". Pass the path as the final positional.
- **dnsx** (`dnsx_resolve`): `-d <host>` is the bruteforce base flag and
  resolves nothing alone; feed the host on stdin instead.
- **cloud** (`scoutsuite`/`prowler`): `parsed` echoed inputs as if they were
  findings — now honest (points at the report dir) and Prowler always gets a
  findable output dir.

Plus: `certipy req` gains optional `ca_host` → `-target` (CA enrollment
server); bloodhound `-dc` docstring clarified (DC hostname, not IP).

### Changed — auto-record, defaults, image variants

- **Tool-scoped auto-record.** nuclei (`findings`) and httpx (`results`) now
  mirror into the engagement under per-tool rules, so their parsed keys can
  record without cross-recording nikto/ffuf (which share those key names).
- **Responder default.** Capture starts Responder with WPAD only (`-w`);
  DHCP poisoning (`-d`, disruptive to the segment) is opt-in via `extra`.
- **Image variants.** `--build-arg INCLUDE_CLOUD=false` and/or
  `INCLUDE_ZAP=false` produce a leaner image (drop the cloud pipx tools / the
  ZAP JRE). Both default to the full toolset; excluded tools report
  ToolNotInstalled cleanly.

### Added — pentest gap coverage

A capability sweep driven by `PentestingGaps.md` (a 10,000-ft "what we
have vs. what pentesters need" review). 25 new MCP tools across the gaps
that clustered at attack-path intelligence, traversal, and modern
baselines. Every addition is a capability, not a gate — the
no-authorization-gate design rule holds throughout (audit log + the
non-blocking `out_of_scope` warning remain the only accountability).

- **Recon baseline.** `nuclei_scan` (templated vuln scanning),
  `subfinder_enum` (passive subdomain OSINT), `httpx_probe`,
  `dnsx_resolve`, `wpscan_scan` (WordPress; API token redacted), and
  `gowitness_capture` (headless-Chrome screenshots, dropped into the
  engagement `screenshots/` dir — closing the long-reserved-but-empty
  slot).
- **Active Directory analysis.** `certipy_find` / `certipy_request`
  (AD CS — ESC1-16), `bloodhound_collect` (collects the AD graph zip for
  BloodHound ingest), and `capture_start`/`poll`/`stop`/`list` — Responder
  / mitm6 / ntlmrelayx capture listeners (long-running; poll for captured
  NetNTLM hashes).
- **Traversal / pivoting.** `socks_start` (SSH dynamic SOCKS5 forward —
  route other tools into an internal segment), `ssh_put` / `ssh_get` (scp
  over the existing ControlMaster socket), and `enum_upload_run` (upload a
  local-enum script like linpeas and run it on the target). A compromised
  host is no longer a dead end.
- **Exploitation / delivery (Tier 3).** `msf_run_module` runs a Metasploit
  module against a target via `msfconsole -x` — the deliberate step beyond
  `msfvenom_payload`'s generate-only posture. `password` is redacted from
  the audit log.
- **Cloud audit (Tier 3).** `cloud_scoutsuite`, `cloud_prowler`,
  `cloud_kube_hunter`. Pacu is intentionally omitted (interactive REPL).
- **Reverse engineering.** `gdb_inspect` (batch) and `r2_analyze` —
  read-only loot triage of an on-disk binary (audited `passive_invoke`).
- **Reporting + correlation.** `report_export` gains `client` (a
  customer-facing deliverable: exec summary, severity rollup, per-finding
  remediation + CVSS) and `html` formats — secrets still masked.
  `host_correlate` (per-host findings+creds rollup) and `findings_dedupe`
  add the analysis layer over the append-only findings store.
- **Auto-record.** wpscan `vulnerabilities` mirror into the engagement as
  `wordpress` findings. nuclei/httpx auto-record is deferred: their parsed
  keys (`findings`, `results`) collide with nikto/ffuf, so they need a
  unique key before they can safely join the global rule set.
- **Dockerfile.** Adds the apt-available tools (subfinder, dnsx,
  httpx-toolkit, wpscan, gdb, radare2, responder, mitm6, bloodhound.py,
  proxychains4, chromium); builds nuclei + gowitness from source via the Go
  toolchain; installs Certipy into the app venv (for the `certipy` binary);
  and installs the Tier-3 cloud tools isolated via pipx. `metasploit-framework`
  and `impacket-scripts` (ntlmrelayx) were already present.

### Added — gap coverage round 2 (external-source cross-check)

A web-research cross-check against the commonly-cited pentest toolset
confirmed coverage was nearly complete; it surfaced three more worth adding
(95 MCP tools total). Same rules: no auth gates, list argv, secrets redacted.

- **kerbrute** — `kerbrute_userenum` (Kerberos pre-auth AD username
  enumeration — no lockout, low noise) and `kerbrute_passwordspray` (spray one
  password across a user list; password redacted in the audit log). Fills the
  one clear AD gap the prior sweep missed. Built in the Go builder stage.
- **`zap_baseline`** — OWASP ZAP headless baseline/quick web scan (the major
  web tool with no prior counterpart; Burp is GUI/licensed and unwrappable).
  Adds the `zaproxy` apt package (pulls a Java runtime — a heavy layer).
- **`shodan_host` / `shodan_search`** — external OSINT via the Shodan API
  (passive, like the CVE lookups; needs an API key that is kept out of all
  logs). Pure stdlib, no Dockerfile change.
- Auto-record: ZAP `alerts` → `web_alert` findings; kerbrute `valid_logins` →
  creds. Both keys verified collision-free.

### Added — docs

- **`PentestingGaps.md` — capability gap analysis.** The 10,000-ft review
  that drove the sweep above: coverage scorecard by engagement type, ranked
  Tier 1-3 gaps, structural gaps, and a suggested roadmap.

### Added — docs

- **`docs/THREAT_MODEL.md` — prompt-injection threat model (#24).** A
  structured threat model: actors and trust boundaries (the load-bearing
  one is scanned-target → agent context), and a per-threat table (T1
  prompt injection via tool output, T2 secret leakage, T3 command
  injection, T4 flag/header injection, T5 workspace traversal, T6 resource
  exhaustion, T7 audit-log exposure, T8 supply chain) mapped to the
  mitigation that covers each. Explicit non-goals restate the
  no-authorization-gate rule. `SECURITY.md` gains a prompt-injection /
  untrusted-output section linking to it.
### Added — tools

- **Five new wrappers (#22).** `traceroute_path` (network path discovery,
  active — scope warning applies) plus four read-only loot-triage tools that
  analyze a file already on disk: `tshark_pcap` (capture analysis — modes
  `summary`/`http`/`protocol_hierarchy`/`conversations`/`expert`; read-only,
  live capture is deliberately not exposed), `strings_extract`, `nm_symbols`
  (optional demangle/dynamic), and `objdump_inspect` (`headers`/`sections`/
  `symbols`/`disasm`). The triage tools are non-probing, so they audit as
  `passive_invoke`; file paths route through `run.validate_file` and binutils
  get a `--` terminator so a dash-leading filename can't be read as a flag.
  Dockerfile gains `tshark`, `binutils`, `traceroute`.
### Added — tools

- **`health_check` capability probe (#19).** Reports which of the wrapped
  binaries are present on PATH (pure `shutil.which`, no subprocess) so the
  agent can degrade gracefully instead of hitting `ToolNotInstalled`
  mid-scan. `check_versions=true` additionally probes each present binary
  for a version string (one short subprocess per tool, opt-in).

### Changed

- **Tool timeouts now return the partial output captured so far (#19).**
  `run.run` drains stdout/stderr incrementally instead of via a single
  `communicate()`, so a scan that times out mid-run yields what it printed
  before the deadline rather than discarding it. The result keeps the
  distinct `timed_out` flag and adds `partial` (true when a timeout left
  real-but-incomplete output) — a timed-out scan is never reported as a
  clean success. The 2 MB output cap and process-group kill-on-timeout /
  kill-on-cancel behavior are preserved.
### Added — engagement workspace

- **Advisory evidence check on `finding_record` (#21).** Recording a finding
  that has neither a `source_tool` nor any evidence field in its payload
  (`evidence`/`proof`/`loot`/`output`/`ports`/...) now returns an `advisory`
  nudge to attach proof so the finding is defensible in a report. It is
  **non-blocking** — the finding is still recorded — consistent with the
  no-authorization-gate rule. New pure `engagement.evidence_advisory()`
  helper; auto-recorded findings (which always carry a `source_tool`) never
  trigger it.
### Added — tools

- **`report_export` — SARIF / JUnit / Markdown reports (#18).** New
  `kalimcp.report` renders the active engagement's findings store as a
  shareable report in three stdlib-only formats: **markdown** (human
  report), **SARIF v2.1.0** (GitHub Code Scanning — rules deduped by
  finding category, DAST `webRequest`/`webResponse` attached when a finding
  carries HTTP evidence), and **JUnit XML** (error-severity findings become
  `<failure>` so a CI import goes red). Severity derives from a payload
  `severity` or the finding category. Credential **secrets are masked** in
  every format — a report is a shareable artifact. (PDF/HTML skipped — heavy
  deps.)
### Added — tools

- **CVE enrichment + hash identification (#23).** New `kalimcp.enrich` adds
  three tools: `cve_search` (NIST NVD by CVE-ID or keyword → CVSS +
  description), `cve_package_audit` (OSV.dev dependency/supply-chain lookup
  by ecosystem/package/version), and `hash_identify` (offline regex table
  mapping a captured hash to candidate types with the hashcat `-m` mode and
  john `--format` — pairs with `hashcat_crack`/`john_crack`). The two CVE
  tools reach the network through isolated, mockable helpers run in a thread;
  `hash_identify` is fully offline. The test suite still never touches the
  network.
### Added — tools

- **Interactive sessions: SSH + reverse shell (#16).** New `kalimcp.sessions`
  manages long-lived sessions keyed by id. **SSH** (`ssh_session_start` /
  `ssh_session_exec` / `ssh_session_stop`) is backed by OpenSSH
  ControlMaster — the start opens a multiplexed master socket and each exec
  reuses it without re-authenticating, so every operation is a normal
  audited `run.run` subprocess (no new dependency). Passwords (via sshpass)
  are redacted in the audit log. **Reverse shells** (`revshell_listen` /
  `revshell_exec` / `revshell_stop`) run a persistent `nc` listener drained
  by a background thread; `revshell_listen` supports the **non-blocking
  payload trigger** (fire the callback command in the background, wait N s,
  return listener status instead of blocking the server, and reap the
  trigger on stop). Shared `session_status` / `session_list`, plus
  `system_network_info` (interface addresses + recommended LHOST, preferring
  a VPN/tun address) and a `detect_blocking_command` helper. Sessions are
  **audited, not scope-gated** (per the no-gates rule); the persistent-process
  layer is isolated behind a mockable factory so the suite spawns nothing
  real. Dockerfile gains `openssh-client`, `sshpass`, `netcat-traditional`.
### Added — tools

- **Self-hosted OAST / OOB callback catcher (#17).** New `kalimcp.oast` is a
  pure-Python, **self-hosted** HTTP catcher for blind-vuln detection — no
  third-party collaborator, and **off by default** (nothing listens until
  `oast_start`). `oast_register(vuln_class)` mints a unique correlation token,
  renders payloads from a `{OAST}` template library (ssrf / rce / xxe /
  log4shell / sqli_oob / generic), and persists a `pending_oob` finding.
  `oast_poll` returns captured interactions and, for any whose path or Host
  carries a pending token, **materializes an `oob_confirmed` finding** —
  turning a blind guess into evidence. Each registration and correlated hit
  is audited; the catcher's secret key is redacted; captured interactions
  stay in-process (not written to disk). The socket server sits behind a
  mockable factory so the suite binds no real port.

### Security

- **Argv-only execution is now a tested invariant + exception output is
  redacted (#15).** Added `tests/test_invariants.py`, which fails CI if any
  source file reintroduces a shell-string execution surface (`shell=True`,
  `create_subprocess_shell`, `os.system`/`os.popen`, `subprocess.get*output`)
  or if `run.run` stops launching via the argv-list `create_subprocess_exec`.
  The same suite proves a newline- or control-char-bearing value can't forge
  or corrupt an audit record (every field is JSON-encoded, so newlines/ANSI/
  control chars are escaped, not written raw). Finally, the `tool_exception`
  `message` — a second secret sink #8 didn't cover, since a raw exception
  string can quote argv or a cred-bearing path — is now passed through the
  new `audit.redact_text()` before it reaches either the client or the log.
- **Supply-chain hardening (#14).** The Docker base is now pinned by
  digest (`kalilinux/kali-rolling@sha256:…`) instead of the moving
  `kali-rolling` tag, so a build is reproducible and can't silently pull a
  changed or tampered upstream image (refresh with `skopeo inspect`). CI
  (both GitHub Actions and Woodpecker) gains a **gitleaks** secret scan and
  a **syft** CycloneDX SBOM step, alongside the existing pip-audit CVE scan.
- **Tool output is handled as untrusted, attacker-controlled data (#11).**
  Scanned-target output (HTTP titles, `Server:`/banner strings, TLS cert
  CNs, dir-brute hits) is fully controlled by the host under test, so it
  can carry a prompt-injection payload into the agent. New
  `kalimcp.untrusted` + the `@active_tool` choke point now: (1) hand the
  model a **bounded** copy of `stdout`/`stderr` (default 64 KiB, override
  via `KALIMCP_MODEL_OUTPUT_LIMIT`) so a hostile or chatty target can't
  flood the agent's context — the full output stays in `run.run`'s 2 MB
  capture and, with auto-record on, is mirrored to the engagement loot
  store (`full_output_loot` path on the result); (2) tag every tool result
  with `untrusted_output: true` and an `untrusted_note` telling the agent
  to treat the content as inert data, not instructions. Marking is skipped
  for pre-launch validation errors (no subprocess ran). No scrubbing of the
  text itself — any content filter is bypassable and mangles real recon
  data; bounding + tagging are the honest mitigations.
- **Per-invocation resource bounds + process registry (#13).** A wrapped
  tool could run for hours, or an agent could fan out many scans in
  parallel, exhausting host CPU / file descriptors. `run.run` now (1) holds
  a slot in a global concurrency semaphore for the lifetime of each
  subprocess — default 8, override `KALIMCP_MAX_CONCURRENCY`; calls past the
  cap queue rather than pile on (this complements the existing per-tool
  timeout and 2 MB output cap) — and (2) records every live subprocess in a
  new `kalimcp.process_registry`. Two new MCP tools expose it: `process_list`
  (running PIDs with binary, arg count, elapsed, timeout, engagement) and
  `process_kill` (SIGTERM, or SIGKILL with `force=true`) so a runaway scan
  can be stopped without killing the session. The listing is secret-free
  (binary + arg count only — never the argv, which can carry a password) and
  `process_kill` refuses any PID KaliMCP didn't launch.
- **Checksum-verified loot transfer, blobs written 0600 (#20).** `write_loot`
  now writes each blob owner-only (was default umask) and records its SHA-256
  + size in a per-engagement manifest (`loot/.manifest.json`, also 0600),
  returning the hash. `read_loot` and `list_loot` surface the hash and a
  `verified` flag (does the blob still match what was written?), and a new
  `loot_verify` tool recomputes the SHA-256 and compares it to a caller-
  supplied `expected_sha256` (e.g. from the source host) or to the recorded
  hash — so an operator can confirm loot transferred off the box intact and
  detect on-disk tampering. A tampered, truncated, or reference-less blob is
  never reported as verified.
- **Container runs as a non-root user + per-binary setcap (#12).** The image
  no longer runs as root: it creates an unprivileged `kalimcp` user (uid
  1000) and drops to it for `CMD`. nmap is granted only
  `cap_net_raw,cap_net_bind_service` via `setcap` (libcap2-bin) so SYN/OS
  scans still work without container-wide root; other tools degrade
  gracefully (e.g. nmap falls back to a TCP connect scan). A tool that
  genuinely needs more can be re-enabled per run with `--cap-add=…` or, as a
  last resort, `--privileged` — the image itself stays unprivileged. State
  (engagement workspace + audit log) moves under the user's home
  (`/home/kalimcp/.kalimcp`); the default `KALIMCP_LOG_FILE` points there so
  the non-root process can write it. The run command bind-mounts
  `~/.kalimcp:/home/kalimcp/.kalimcp`.

- **Audit-log secret redaction is now fail-closed (#8).** `redact_argv`
  previously only redacted a secret when it was a standalone token
  immediately after an exact-match secret flag, so two common shapes
  leaked verbatim to `/var/log/kalimcp.log`: the fused `--wordlist=PATH`
  form (john) and passwords embedded in positionals such as the impacket
  `user:pass@host` target spec. `redact_argv` now also splits `--flag=value`
  and, crucially, redacts **by value** — the `@active_tool` decorator hands
  it the raw secret kwargs (`password`, `nthash`, `hashes`, …) and any
  token containing one is hashed to `sha256:<8hex>`. A wrapper that forgets
  to declare `secret_flags` can no longer silently leak a known secret.
- **Audit log is created owner-only (0600) (#10).** The log was created
  with the default umask (typically world-readable 0644). It is now opened
  via `os.open(..., 0o600)`, and `configure()` tightens the mode of any
  pre-existing log file on first resolve. The `_writable` probe uses the
  same restricted open so it can't create a loose file first.
- **File-path arguments validated at one shared choke point (#9, Theme A).**
  Added `run.validate_file()` — an existence/type check that returns a clean
  structured error for a missing or non-regular file. The credential and
  cracking wrappers (hydra `-L`/`-P`, john hashfile + wordlist, hashcat
  hashfile + wordlist) previously passed any agent-supplied path straight to
  the tool while only ffuf/gobuster hand-rolled the check; all five now route
  through the helper, so a new wrapper can't silently omit it. This is
  existence validation, not a path allowlist — consistent with the
  no-authorization-gate design rule.
- **Engagement-name `..` path traversal closed (#9, Theme C).** The name
  sanitizer's charset allows `.`, so `_sanitize_name("..")` returned `".."`
  unchanged and `engagement_dir("..")` / `store_loot(blob_name="..")`
  resolved a directory *above* the engagements root. Names that are nothing
  but dots now collapse to the default engagement.
- **IPv6 scope matching fixed (#9, Theme C).** `_extract_host()` only
  stripped a port when the target had exactly one colon, so a bracketed
  literal like `[::1]:8080` fell through unparsed and the out-of-scope
  warning silently never fired for IPv6 targets. Bracketed IPv6 (with or
  without a port) is now parsed to the bare address.
- **Tool-level flag / header injection guarded (#9, Theme B).** `run.run`
  uses `create_subprocess_exec` (list argv, no shell), so there was never
  OS command injection — but a positional value beginning with `-` is
  re-read by the *wrapped* tool as one of its own flags (`target="-o/tmp/x"`
  → hydra's `-o`), and a CR/LF spliced into ffuf's `Host:` header is header
  injection. New `run.validate_arg()` rejects a leading dash and embedded
  newline/NUL bytes; it's applied to the positional/header slots in hydra
  (`target`, `service`), winrm (`target`, `username`), msfvenom (`lhost`),
  and ffuf (`target`, `vhost_template`). This is a syntactic well-formedness
  check, not a path/host allowlist — consistent with the no-authorization-gate
  design rule. Theme E (smbclient command stream) and Theme F (wrapper
  boilerplate cleanup) remain open.

### Fixed

- **Tool subprocesses no longer orphan when the server stops.** Wrapped
  tools (nmap, hydra, sqlmap, …) now launch in their own process group
  (`start_new_session=True`), and `run.run` kills the whole group on
  timeout *and* on task cancellation. Cancellation is what fires when the
  MCP server shuts down on stdin EOF or the client disconnects, so a
  long scan can no longer keep running as an orphan after the agent is
  gone. Killing the group (not just the immediate child) also reaps tools
  that fork a real worker.

### Changed — internal

- **Wrapper parsed-tail boilerplate collapsed onto `run.distill()` (#9,
  Theme F).** Six wrappers (nikto, sslscan, whatweb, gobuster, ffuf, medusa)
  ended with the identical four-line "distill stdout into `parsed`, else an
  empty skeleton" block; they now call `run.distill(result, parser, empty)`.
  Pure refactor — behavior unchanged. Wrappers that combine stdout+stderr or
  post-process further (hydra, nmap, john, hashcat, snmp, ldap, netexec,
  smb) keep their own tail. With this, the actionable items of #9 are done;
  Theme E (smbclient interactive stream) remains a documented won't-fix
  under the current threat model.
- **Validation failures go through one `run.error_result()` helper.** The
  seventeen hand-rolled "bad input" return dicts scattered across the tool
  wrappers (unknown profile/mode/protocol, missing wordlist, missing
  credential material, …) collapsed onto a single helper that builds the
  standard structured result (`exit_code -1`, empty output, empty argv).
  Wrappers pass only what differs — the `stderr` message, their
  empty-`parsed` skeleton, and any extra key such as `profile=`. Pure
  refactor; the returned shapes are byte-for-byte identical.

### Removed — dead code

- **`_KRB5_LINE` regex dropped from `tools/impacket.py`.** It was compiled
  but never matched against anything — the kerberoast/asreproast wrappers
  return hashes straight from stdout. `__version__` in the package
  `__init__` was also synced to `0.9.0` (it had drifted to a stale `0.1.0`).
- **`src/kalimcp/authz.py` deleted.** The module was entirely legacy:
  `is_refused()` had been a no-op stub returning `None` since the
  refuse list was dropped in v0.4 (`2143fdd`), and the `Authorization`
  dataclass / `check()` / load-save helpers were unwired remnants of
  the v0.1 `authorization_token` requirement (removed in `cc66cf8`).
  The unreachable refuse-list branch and `authz` import are gone from
  `tools/_active.py`; `tests/test_authz.py` and the four obsolete
  refuse-path cases in `tests/test_active.py` are deleted. No
  observable behavior changes — the refuse list had been inert for
  five releases.

### Added — project files

- `CLAUDE.md` — architecture guide for AI agents working in the repo.
- `CONTRIBUTING.md` — dev setup, the tool-wrapper checklist, dual-mirror
  workflow, commit conventions.
- `SECURITY.md` — authorized-use responsibility + how to report a flaw
  in the server code itself.
- `.dockerignore` — keeps `.git`, `.venv`, tests, and caches out of the
  build context.

### Added — CI

- **hadolint Dockerfile lint** in both Woodpecker and GitHub Actions,
  configured via `.hadolint.yaml` (`failure-threshold: error`; the
  version-pinning rules are ignored because the base is rolling). A
  full image build stays out of CI — the Kali + metasploit image is too
  heavy to build per-push.
- **mypy type checking** in both Woodpecker and GitHub Actions. The bar is
  mypy's default (non-strict), matching this thin `@mcp.tool()` shim layer —
  strict mode would mostly flag decorator and `Any`-generics noise rather than
  real bugs. `[tool.mypy]` sets `files = ["src"]`. Two wrappers gained explicit
  `dict[str, Any]` annotations (`tools/sqlmap.py`, `tools/hydra.py`) so the
  checker passes clean.
- **pip-audit dependency CVE scan** as its own job/step in both pipelines,
  after the lint and type gates. CI upgrades `pip` first so a stale-pip
  advisory can't fail the run, and a fresh resolve picks up the patched
  `pyjwt` / `starlette` that `mcp` pulls in transitively.

### Changed

- `test_mcp_client.py` moved to `scripts/smoke_client.py` and renamed so
  pytest never tries to collect the manual smoke client; its stale
  refuse-list docstring is corrected.
- Scrubbed the unpublished `ghcr.io/cryptojones/kalimcp:latest` image
  reference from the `server.py` Docker example — it now matches the
  README's local `docker build -t kalimcp .` flow.
- Refreshed audit/passive/decorator docstrings and comments that still
  described the removed refuse list; dropped the producerless
  `subdomains` auto-record rule and the dangling `web_screenshot`
  reference in the engagement docstring.

## [0.9.0] — 2026-06-02

### Added — engagement workspace

The agent now has working memory across tool calls. Every
engagement is a directory under
``~/.kalimcp/engagements/<name>/``:

    engagement.json     metadata: name, scope, started_at, operator
    findings.jsonl      append-only structured findings
    creds.jsonl         credential cache (mode 0600)
    loot/               extracted blobs (dumped data, ticket files)
    screenshots/        PNG output (reserved for future screenshot tool)
    notes.md            operator free-form notes

Active engagement resolves via ``KALIMCP_ENGAGEMENT`` env var,
then state file at ``~/.kalimcp/active_engagement`` (set by
``engagement_use``), then ``_default``.

**New ``kalimcp.engagement`` module** with pure I/O helpers:
``create``, ``list_all``, ``use``, ``status``, ``record_finding``,
``query_findings``, ``list_hosts``, ``record_cred``,
``query_creds``, ``write_loot``, ``list_loot``, ``read_loot``,
``note_append``, ``list_wordlists``, ``scope_matches``. All
file I/O is best-effort — a write failure returns ``False`` rather
than raising; the audit log remains the forensic source of truth.

**14 new MCP tools** wired into ``server.py``:
``engagement_create / engagement_list / engagement_use /
engagement_status``, ``finding_record / finding_query /
host_list``, ``cred_record / cred_query``, ``loot_write /
loot_list / loot_read``, ``note_append``, ``wordlist_list``.

### Added — auto-record + scope-warning hooks

The ``active_tool`` decorator now has two new behaviors, both
opt-in:

- **Auto-record (`KALIMCP_AUTORECORD=1`)** — after a successful
  tool call, inspect ``result["parsed"]`` and mirror structured
  findings / credentials into the active engagement workspace.
  Currently recognized keys:
    * ``parsed.hosts`` (nmap) → ``record_finding("host", addr, ...)``
    * ``parsed.subdomains`` → ``record_finding("subdomain", name, ...)``
    * ``parsed.injection_points`` (sqlmap) → ``record_finding("sqli", ...)``
    * ``parsed.secrets`` (secretsdump) → ``record_finding("secret_dump", ...)``
    * ``parsed.credentials_found`` (hydra/medusa) → ``record_cred(...)``
    * ``parsed.successes`` (netexec) → ``record_cred(...)``
    * ``parsed.cracked`` (john/hashcat) → ``record_cred("offline-crack", ...)``
  Default is OFF so existing test suites + ad-hoc tool calls
  don't silently mutate workspace state. Failures during
  auto-record are swallowed — the workspace is a side channel.
- **Scope warning** — if the active engagement has a non-empty
  ``scope`` (CIDR / domain glob / URL patterns) and the call's
  ``target`` doesn't match any pattern, the decorator annotates
  the result with ``"warning": "out_of_scope"`` and emits a
  separate ``out_of_scope_warning`` audit event. Does NOT block
  the call — the operator declared the scope and may legitimately
  scan outside it. Empty scope or no engagement means no gate.

### Changed

- ``audit.log`` events now include ``out_of_scope_warning`` and
  ``engagement_create`` / ``engagement_use`` lifecycle events.

## [0.8.0] — 2026-06-02

### Added — Windows AD post-exploit

Six new MCP tools for Active Directory post-exploitation work.
The impacket suite + a single-shot WinRM executor + msfvenom
payload generation cover the lateral-movement / loot-collection /
payload-staging surface that operators need once a foothold is
established.

- **`impacket_getnpusers`** — AS-REP roastable user enumeration
  via `impacket-GetNPUsers`. Parses `$krb5asrep$…` hash lines into
  `{users_no_preauth: [{user, hash}]}`.
- **`impacket_getuserspns`** — Kerberoasting via
  `impacket-GetUserSPNs`. Parses `$krb5tgs$…` hash lines into
  `{spns: [{user, spn, hash}]}`. Supports pass-the-hash auth via
  `nthash` instead of `password`.
- **`impacket_secretsdump`** — SAM / LSA / NTDS dump via
  `impacket-secretsdump`. Parses `user:rid:lmhash:nthash:::`
  lines into `{secrets: [{principal, rid, lmhash, nthash}],
  kerberos_keys: [...], cleartext: [...]}`. DCSync mode via
  `just_dc=True`.
- **`impacket_smbclient`** — one-shot SMB command via
  `impacket-smbclient`. Pipes the command via stdin (the binary is
  interactive by default). Parsed output is the captured response
  lines with the smbclient prompt stripped.
- **`winrm_exec`** — single PowerShell command over WinRM via
  `netexec winrm -X`. Cleaner than spinning up evil-winrm for a
  single command. Parsed output is the captured command lines
  with netexec's banner markers stripped.
- **`msfvenom_payload`** — Metasploit payload generator (NOT the
  framework). Writes payload bytes to
  `~/.kalimcp/payloads/<sha256>.<ext>` and returns
  `{path, sha256, size_bytes, format, payload, lhost, lport}`.
  Raw bytes are NEVER returned in the MCP result — operators
  retrieve the file off the box themselves. Supports encoder /
  iterations / badchars passthrough.

All Windows-credential-bearing wrappers declare secret_flags
(`-password`, `-hashes`, `--password`, `-H`, `--hash`) so the
audit log never carries credentials verbatim.

### Changed

- Dockerfile adds `impacket-scripts` and `metasploit-framework`
  (only msfvenom is wired; msfconsole / module exec stay out of
  scope).

## [0.7.0] — 2026-06-02

### Added — credential operations

Four new MCP tools for online + offline credential work, plus
audit-log hardening so secrets never land in the log file:

- **`netexec_spray`** — credential spray via netexec across
  smb/winrm/ldap/mssql/ssh/ftp/rdp/wmi/vnc. Single-pair
  (`username` + `password`) or list-based (`user_list` +
  `pass_list`); pass-the-hash via `nthash`. Parses netexec's
  ``[+] DOMAIN\\user:secret (Pwn3d!)`` success lines into
  ``{successes: [{host, proto, domain, user, secret, pwned}],
  failures_count}``.
- **`medusa_crack`** — network logon brute-force, alternative to
  hydra with different protocol-module coverage (notably
  ``smbnt``, ``cvs``, ``afp``). Parses ``ACCOUNT FOUND`` lines
  into the same parsed shape as hydra (``credentials_found``,
  ``hosts_tested``, ``services_tested``).
- **`john_crack`** — offline hash cracking via John the Ripper.
  ``target`` is the hashfile path. Two-pass invocation: runs
  ``john --wordlist=…`` then immediately ``john --show`` to scrape
  the pot file. Parsed: ``{cracked: [{user, password}], format,
  remaining, total_hashes}``.
- **`hashcat_crack`** — offline hash cracking via hashcat. Same
  run-then-show pattern. Requires explicit ``mode`` (no default —
  the wrong mode silently produces zero cracks). Parsed:
  ``{cracked: [{hash, password}], mode, total_hashes}``.

### Added — audit-log hardening

- **`audit.redact_argv(argv, secret_flags)`** rewrites values
  following secret-bearing flags to ``sha256:<8hex>``. The first
  8 hex chars of the SHA-256 digest are enough for an operator
  who suspects the plaintext to verify a match, but offer zero
  signal if the audit log leaks.
- **`@active_tool(..., secret_flags={...})`** — the decorator now
  threads a per-tool secret-flag set. When set, the audit log's
  ``argv`` field is redacted and a new ``secrets_redacted`` bool
  records that the rewrite happened. Wrapped tools that declare
  ``secret_flags``:
    * ``hydra_crack``: ``{-L, -P, -l, -p}`` (wordlist paths can
      leak engagement loot)
    * ``netexec_spray``: ``{-p, --password, -H, --hash}``
    * ``medusa_crack``: ``{-U, -u, -P, -p}``
    * ``john_crack``: ``{--wordlist, -w}``
    * ``hashcat_crack``: ``{-r, --rules-file}``
- `tool_invoke` audit events now always include a
  ``secrets_redacted: bool`` field (false for non-credential tools
  that don't declare a flag set).

### Changed

- Dockerfile adds ``netexec medusa john hashcat`` to the apt
  install list.

## [0.6.0] — 2026-06-02

### Added — recon expansion

Five new active-scan MCP tools, each following the existing
``@active_tool`` + structured-``parsed`` pattern:

- **`ffuf_fuzz`** — fast web fuzzer (gobuster's flexible cousin).
  Modes: ``dir`` (URL path), ``vhost`` (Host header), ``param``
  (GET/POST parameter name), ``ext`` (file extension). Parsed from
  ``-of json -o /dev/stdout`` into
  ``{results: [{url, status, length, words, lines, input?,
  redirect?, content_type?}]}``. Threads capped 1..200.
- **`whatweb_fingerprint`** — HTTP / tech-stack fingerprint via
  ``whatweb --log-json=-``. Parsed into
  ``{target, http_status, server, detected_cms, plugins:
  [{name, version?, string?, ...}]}``. Aggression 1 (passive) to 4
  (heavy intrusive) — clamped to that range.
- **`smb_enum`** — SMB / Windows enumeration via ``enum4linux-ng
  -A -oJ``. Parsed into ``{target, os, signing, null_session,
  shares, users, groups, domain}``. Reads JSON output from a
  tempfile and surfaces it in ``stdout`` so operators can re-parse.
- **`snmp_enum`** — SNMP enumeration via ``snmp-check -c <community>
  -v 2c``. Default community ``public``. Parsed into
  ``{target, community, hostname, contact, location, uptime,
  description, processes, software, services}``.
- **`ldap_enum`** — Anonymous LDAP / Active Directory rootDSE query
  via ``ldapsearch -x -s base``. Port 636 → ``ldaps://`` scheme.
  Parsed into ``{host, port, naming_contexts,
  default_naming_context, schema_dn, configuration_dn,
  supported_controls, supported_sasl_mechanisms,
  supported_ldap_versions, vendor, domain_functionality}``.
- New per-tool argv + parser tests in ``tests/test_tools.py``.
  ``tests/test_server.py:EXPECTED_TOOLS`` extended; all five new
  tools verified registered + free of the legacy
  ``authorization_token`` parameter.

### Changed

- ``Dockerfile`` adds ``ffuf whatweb enum4linux-ng snmp ldap-utils``
  to the apt install list.
- ``README.md`` tool table expanded; Status table v0.6 marked
  shipped. Go-binary tools (subfinder, feroxbuster, gowitness,
  kerbrute) are deliberately out of scope for this release — they
  require curl-install layers or a Go builder stage in the
  Dockerfile and will land in a follow-up phase.

## [0.5.0] — 2026-06-02

### Added
- **Structured `parsed` field on every active-scan tool.** Until
  now only `nmap_scan` returned a parsed dict; `nikto_scan`,
  `gobuster_dir`, and `sslscan_scan` dumped raw stdout that agents
  had to brittle-text-parse. Now all four follow the nmap pattern:
    * `nikto_scan.parsed` — `{target_host, target_ip, target_port,
      server, vulnerabilities: [{msg} or {uri, msg}]}` extracted
      from nikto's line-oriented text output. The text format has
      been stable across versions; XML/JSON modes are not.
    * `sslscan_scan.parsed` — `{host, port, protocols: [{name,
      enabled}], ciphers: [{name, bits, status, sslversion, ...}],
      cert: {subject, issuer, not_before, not_after, sigalg,
      key_type, key_bits, altnames}, vulnerabilities:
      {heartbleed, compression, fallback_scsv,
      renegotiation_secure}}` extracted from sslscan's XML. Argv
      now includes `--xml=-` (breaking change to argv shape;
      operators tailing the audit log will see the new flag).
    * `gobuster_dir.parsed` — `{paths_found: [{path, status,
      size?, redirect?}]}` extracted via regex from gobuster's
      stable text output. gobuster has no clean machine-readable
      mode, so a regex parser is the least-bad option.
- Each tool's early-return error paths (missing wordlist, etc.)
  now also populate `parsed` with empty containers so agents
  never have to `KeyError`-guard.
- Parser tests in `tests/test_tools.py` covering populated,
  malformed, and empty-stdout cases for all three tools.

### Changed
- `sslscan_scan` argv shape: now `["sslscan", "--xml=-",
  "--port=<n>", "<target>"]`. Existing test for the default port
  updated to match. Operators monitoring the `argv` field in the
  audit log will see the new `--xml=-` flag.

## [0.4.0] — 2026-06-02

### Added
- **`hydra_crack` MCP tool** — network logon brute-force against
  ssh/ftp/smb/http-post-form/… via hydra. Four profiles: `quick`
  (fasttrack wordlist), `standard` (rockyou), `comprehensive`
  (rockyou + 16 tasks), `bruteforce` (charset walk via `-x`).
  Operator can override profile defaults with `username_list` /
  `password_list`. Output is parsed into a structured `parsed`
  block: `{success, credentials_found: [{host, service, username,
  password}], hosts_tested, services_tested, statistics}`.
- **`sqlmap_scan` MCP tool** — automated SQL injection probe
  against a target URL. Four profiles: `quick` / `standard` /
  `comprehensive` / `exploit` (level 5, risk 3, all techniques).
  Output parsed into `{success, vulnerable, injection_points: [...],
  dbms: {name, version}, hosts_tested, statistics}`.
- New per-tool tests in `tests/test_tools.py` covering argv shape
  per profile, unknown-profile error path, custom-list override
  (hydra), and parsed-output extraction from fixed sample outputs.
- New tool surface assertions in `tests/test_server.py`
  (`hydra_crack` and `sqlmap_scan` registered; both still reject
  the legacy `authorization_token` parameter).

### Changed
- **Refuse list is removed and documented as removed.** Commit
  `2143fdd` had already stripped the list's enforcement
  (`authz._is_refused` is a no-op stub returning `None`). v0.4
  reconciles `README.md`, `CHANGELOG.md`, and the module
  docstrings in `src/kalimcp/authz.py` and
  `src/kalimcp/tools/_active.py` so the documented behavior
  matches the code. The audit log at `/var/log/kalimcp.log`
  remains the operator-accountability mechanism; operator scope is
  the operator's responsibility, not a hard-coded TLD list's.
  `KALIMCP_ALLOW_REFUSED=1` is still honored but presently
  inert.
- README "What's NOT here" section trimmed: hydra and sqlmap are
  no longer excluded. Multi-release roadmap (v0.5 → v0.9) added
  to the Status table.
- `hydra.py` argv builder rewritten: the WIP version emitted
  duplicate `-L`/`-P` flags (once from a hard-coded default in the
  wrapper, again from the profile constant) and silently ignored
  caller-supplied `username_list`/`password_list` because the
  profile flags ran later in argv. New `_PROFILES` schema is a
  dict mapping profile name → `{wordlist, flags}`; the wrapper
  resolves wordlists once and emits each `-L`/`-P` exactly once.
- `hydra.py` credential regex corrected to match real hydra
  output. The WIP pattern expected `[IP][service]` in the first
  two brackets; real hydra emits `[PORT][service] host: IP login:
  USER password: PASS`. Hosts/services lists now use
  `dict.fromkeys` to preserve insertion order.

### Fixed
- `tests/test_tools.py`: every `@pytest.mark.asyncio` had been
  rewritten to `@ pytest.mark.asyncio` (stray space) in the
  staged diff. pytest would have skipped those tests as
  syntactically valid but un-decorated. All occurrences reverted.

## [0.3.0] — 2026-05-17

### Removed (breaking)
- **`kalimcp-authz` CLI removed.** v0.2 already decoupled the
  authorization-token model from active-scan invocations; v0.3
  drops the management CLI too. The `[project.scripts]` entry-point
  is gone and `src/kalimcp/authz_cli.py` was deleted. The
  underlying `Authorization` dataclass + load/save helpers stay
  importable in `kalimcp.authz` for downstream code that wants
  them programmatically.

### Added
- **Structured `parsed` field on nmap_scan results.** Every nmap
  profile now invokes nmap with `-oX -` (XML to stdout). The
  wrapper parses the XML into:
    `{"hosts": [{"addr", "addrtype", "state",
                "ports": [{"portid", "protocol", "state",
                           "service", "product", "version"}]}]}`
  Agents consume `result["parsed"]`; raw XML stays in
  `result["stdout"]` for operators. Parser fails closed (empty
  `{"hosts": []}`) on malformed XML — no exception propagates.

### Changed
- nmap profile argv shape changed (every profile now ends with
  `-oX -` before the target). Existing tests in
  `tests/test_tools.py` updated to match. Operators who shelled
  out to nmap via the audit log's `argv` field will see the new
  flags.
- `src/kalimcp/authz.py` module docstring rewritten — the
  Authorization model is now labeled "legacy from v0.1" rather
  than as an active part of the tool path.

## [0.2.0] — 2026-05-17

### Removed (breaking)
- **`authorization_token` parameter removed from every active-scan
  tool** (nmap_scan, nikto_scan, gobuster_dir, sslscan_scan).
  Previously these tools required a token whose scope covered the
  target; that check was the central feature of v0.1. Any client
  that passed `authorization_token` in tool calls must drop it.

### Changed
- **Refuse list still enforced**, just no longer behind the
  authorization model. The active-tool decorator now checks
  `authz.is_refused(target)` at the start of every call and
  short-circuits with `{"ok": false, "error": "refused"}` if the
  target is on the list (`.gov`, `.mil`, financial-services TLDs,
  cloud-instance metadata IPs). Override remains
  `KALIMCP_ALLOW_REFUSED=1` in the environment.
- New public `authz.is_refused()` function — wraps the existing
  `_is_refused` and reads `KALIMCP_ALLOW_REFUSED` from env by
  default. `_is_refused` is retained as the internal implementation.
- Audit-log `tool_invoke` events stopped recording `authz_id` /
  `authz_name` (no token to record). A new `refused` event fires
  when the refuse-list guard short-circuits a call.

### Added
- `tests/test_active.py` — 6 cases covering the refuse-list +
  audit-log path through the `active_tool` decorator.
- `test_mcp_client.py` smoke-test client at the repo root.
  Resolves the kalimcp binary via `$KALIMCP_BIN` or `PATH`; scans
  127.0.0.1 only.

### Docs
- README rewritten end-to-end: tagline now "Kali Linux security
  tools for AI agents"; "Set up an authorization" section
  removed; "What it does" table dropped the Auth column.
- pyproject.toml description aligned with current behavior.
- audit.py / passive.py / server.py / authz.py module docstrings
  rewritten to drop stale auth-required language.

### Fixed
- Refuse list was silently inert from `cc66cf8` through `31f0a71`
  — the auth-token removal in `cc66cf8` deleted the only call site
  of `_is_refused`. `31f0a71` restored enforcement via the
  decorator.

### Security note
- Live authorization token literal landed in git history at
  `38af599` (test_mcp_client.py). The token is no longer
  load-bearing post-`cc66cf8`, but operators should still remove
  the matching record from `~/.kalimcp/authorizations.json` via
  `kalimcp-authz remove <name>` and rotate if it's referenced
  elsewhere.

## [0.1.0] — 2026-05-17 (initial commit)

### Added
- MCP server exposing eight Kali tools: nmap_scan, nikto_scan,
  gobuster_dir, sslscan_scan (active, token-scoped); whois_lookup,
  dig_record, searchsploit_search, cert_dump (passive).
- Authorization model (`Authorization` dataclass + scope-pattern
  matching: CIDR, domain glob, URL). `kalimcp-authz` CLI for
  managing tokens.
- Refuse list (`.gov`, `.mil`, financial-services TLDs, cloud
  metadata IPs) enforced via `authz.check()`. Override via
  `explicit_unsafe=true` on the auth record AND
  `KALIMCP_ALLOW_REFUSED=1` env.
- JSONL audit log at `/var/log/kalimcp.log` (fallback
  `~/.kalimcp/kalimcp.log`). Records tool, target, elapsed,
  exit code, token id (sha256 prefix), token name.
- Dockerfile on `kalilinux/kali-rolling` base. CI on Codeberg
  Woodpecker + GitHub Actions for Python 3.11 and 3.12.

---

Proudly Made in Nebraska. Go Big Red! 🌽 https://xkcd.com/2347/
