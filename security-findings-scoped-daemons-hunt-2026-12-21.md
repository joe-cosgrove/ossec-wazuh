# OSSEC/Wazuh scoped daemon hunt — 2026-12-21

Commit reviewed: current `master` tip at time of hunt.

## Scope

Remaining C daemons (excluding already-reported items):

- `src/logcollector/` except `read_multiline.c`, `read_snortfull.c`
- `src/os_execd/` except Windows CreateProcess quote-break
- `src/syscheckd/`
- `src/rootcheck/` except `check_rc_if` ifconfig injection
- `src/client-agent/`
- `src/win32/`
- `src/analysisd/decoders/plugins/` except ossecalert_decoder fopen
- `src/shared/` except validate_op OS_IsValidIP and read-alert filename underflow
- `src/os_net/`
- `src/os_xml/`

## Result: 1 NEW HIGH

### HIGH — Syscheck `prefilter_cmd` concatenates unquoted filenames into `popen`, yielding root RCE

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `src/os_crypto/md5_sha1/md5_sha1_op.c` (called from `src/syscheckd/`) |
| **Title** | Unquoted `prefilter_cmd` + filename `popen` is a CVE-2015-3222 sibling: local root RCE |

**Description:** When `<prefilter_cmd>` is set, every MD5/SHA1 checksum path in syscheckd calls `OS_MD5_SHA1_File`, which builds `snprintf(cmd, ..., "%s %s", prefilter_cmd, fname)` and runs `popen(cmd, "r")` with no quoting or metacharacter filtering. A filename containing shell separators (`;`, `` ` ``, `$()`, `|`, etc.) becomes additional shell commands. `ossec-syscheckd` never drops privileges and is started with the other daemons, so the injected command runs as root. This is the same class as CVE-2015-3222 (`seechanges` `system(diff)`), which was fixed with a `filter()`/quoting layer; `prefilter_cmd` was left unquoted. Config parsing only `stat()`s the first whitespace-delimited token of the command (so `/bin/sh -c …` is accepted whenever `/bin/sh` exists). Shared `agent.conf` can also set `prefilter_cmd` with no `remote_commands`-style gate.

**Attack path (local LPE):**

1. Operator enables `<prefilter_cmd>` (e.g. `/usr/bin/tr` or any existing binary) and monitors a directory writable by an unprivileged user (`/home`, `/var/www`, `/tmp`, etc.) with `check_all` / MD5 / SHA1 (default option bits when `check_all="yes"`).
2. Attacker creates a file whose name contains a shell metacharacter payload, e.g. `x; chmod u+s /tmp/stage;#`.
3. On the next syscheck scan (startup DB build or periodic `run_dbcheck` / realtime), `create_db.c` / `run_check.c` call `OS_MD5_SHA1_File` with that path.
4. `popen("/usr/bin/tr …/x; chmod u+s /tmp/stage;#")` runs the injected command as root.

**Attack path (manager → agent without `remote_commands`):**

1. Manager pushes `agent.conf` with `<prefilter_cmd>/bin/sh -c '…payload…'</prefilter_cmd>` (`stat("/bin/sh")` succeeds).
2. Agent syscheckd reloads shared config and hashes any monitored file.
3. `popen("/bin/sh -c '…payload…' /path/file")` executes the payload as root on the agent.

**Impact:** Complete host compromise (root command execution) on any Unix agent/manager where `prefilter_cmd` is enabled and either (a) a monitored tree is writable by a lesser user, or (b) the manager can push `agent.conf`.

**Evidence:**

- `src/os_crypto/md5_sha1/md5_sha1_op.c:34-50` — unquoted `snprintf` + `popen`
- `src/syscheckd/create_db.c:124-132` — FIM DB build uses `prefilter_cmd`
- `src/syscheckd/run_check.c:383-397` — periodic/realtime checksum path
- `src/config/syscheck-config.c:888-908` — config accepts full argv string after `stat` of first token
- `src/syscheckd/config.c:49-58` — shared `agent.conf` is merged into syscheck with no remote-command gate
- `src/syscheckd/syscheck.c` / init — syscheckd stays root (no `Privsep_SetUser`)
- Local PoC: `popen`-equivalent `bash -c '/bin/cat /tmp/…/x; touch pwned; echo y'` created `pwned` (exit 0)

**Remediation:** Never pass `fname` through a shell. Prefer `execve` of `prefilter_cmd` with `fname` as a separate argv element, or open the file in-process and pipe bytes to a carefully argv-built helper. If a shell must be used, apply the same `filter()`/absolute trusted-path pattern used for `seechanges` after CVE-2015-3222, reject metacharacters in filenames, and refuse `prefilter_cmd` from `agent.conf` unless an explicit opt-in (mirror `logcollector.remote_commands`) is set. Drop syscheckd privileges where feasible.

## Negative results (checked, no new MEDIUM+)

| Area | Result |
|---|---|
| `read_mysql_log` / `postgresql` / `mssql` | Room checks before `strncat`; no remaining-length underflow |
| `read_nmapg` | `final_msg_s < 27` guard; port/proto caps prevent signed underflow |
| `read_djb_multilog` | Fixed `strncpy`/`snprintf` into `OS_MAXSTR` |
| `read_command` / `read_fullcommand` | `popen` of config command; `remote_commands` default 0 blocks manager push |
| `read_ossecalert` | Formats alert fields only; no sink beyond queue |
| `read_win_el` | `size_left > 1` guard before `strncat` (signed stays negative-safe) |
| `read_win_event_channel` | Bookmark paths from config location; `/` partially sanitized; no default chain |
| Unix `os_execd` | `execv` argv from allowlisted AR name; timeout list uses strdup'd args; no new injection beyond known AR scripts |
| `seechanges` `system(diff)` | Post-CVE filter escapes `"\$\``; PoC quote/$/` bypasses failed |
| `seechanges` `../` path | Path components from `readdir` cannot contain `/`; admin `..` in config only |
| `create_db` PATH_MAX strncpy | Underflow at `dir_size >= PATH_MAX-1` exists but default FIM trees + `ENAMETOOLONG` make practical LPE unreachable |
| Rootcheck ports/pids/`unix-process` | `system`/`popen` with integer PID/port or hardcoded `ps` path |
| Rootcheck RCL | File/dir/process match only; no command execution from policy text |
| Plugin decoders (pf/sonicwall/symantec) | Bounded extracts; no `fopen`/`system` of agent strings |
| `os_xml` | Custom parser; no ENTITY/DOCTYPE → no XXE; size-capped |
| `os_net` | Standard bind/connect/send/recv; no new overflow in scoped use |
| `client-agent` TCP length | Already reported; FILE_UPDATE `/`→`-` (Win `\` already reported); `UnmergeFiles` already known |
| Win32 UI | Admin-gated config/key write; `run_cmd` unused by dialog paths reviewed |
| Format strings | No `printf(attacker)` in focus paths |
| PID file races | Root-owned `var/run`; `fopen("a")` not a complete LPE alone |

## Exclusions honored (not re-reported)

read_multiline; read_snortfull; ossecalert_decoder path traversal; doDiff hostname; GetAlertData empty filename; Windows AR CreateProcess; Wazuh location prefix local AR; TCP length remoted/agents; rootcheck ifconfig injection.
