# OSSEC/Wazuh scoped injection hunt — 2026-12-18

Commit: workspace `master` at hunt time  
Scope: `src/wazuh_db/`, `src/os_dbd/`, `src/wazuh_modules/`, `wodles/oscap/oscap.py`, `src/syscheckd/seechanges.c`, `src/os_crypto/md5_sha1/md5_sha1_op.c`, `src/rootcheck/{check_rc_pids,check_rc_ports,unix-process}.c`  
Classes: SQLi via string concat, command injection via `system`/`popen`/`wm_exec`  
Require: validated HIGH/CRITICAL with complete attacker→sink→impact chain  
Excluded known list from task prompt (check_rc_if, nested-alert fopen, OS_IsValidIP, ossec2mysql.pl, authd pool, integratord /tmp, read_multiline, doDiff hostname, GetAlertData filename[-1], route-null, Windows AR .cmd, ossec-tweeter, read_snortfull, remoted TCP ErrorExit, csyslogd overflow, agentless DES, TLS 1.2 pin, authd.pass too-short)

## Result: NONE

No **new** HIGH/CRITICAL findings with complete attack chains in scope.

Already-flagged (not re-reported): `src/os_dbd/alert.c` location / PostgreSQL srcip·dstip SQL interpolation (`ossec-wazuh---flagged-vulnerabilities.json`).

## Per-sink validation

### 1. `src/wazuh_db/` — SQL injection

All first-party SQL in `wdb.c`, `wdb_agent.c`, `wdb_fim.c`, `wdb_pm.c` is static text + `sqlite3_bind_*`. No `sqlite3_exec` / snprintf-into-SQL with attacker fields.

- Agent DB path `var/db/agents/%03d-%s.db`: name from remoted keystore via `wdb_agent_loc2name` (paren segment). Enrollment `OS_IsValidName` = `[A-Za-z0-9._-]`, rejects `/`.
- Agent controls only SECURE_MQ suffix after `->` (`mq_op.c`); remoted locmsg is `[id] (name) ip` from keys only.
- `wdb_update_pm`: 2 placeholders, 3 binds — logic bug (updates no-op), not injectable.

### 2. `src/os_dbd/` — MySQL/PostgreSQL

Confirmed: `__DBSelectLocation` / `__DBInsertLocation` embed `location` unescaped; PostgreSQL INSERT embeds raw `srcip`/`dstip`. Agent controls location suffix; ssh-scan2 `(\S+)` allows quotes in srcip. **Already flagged HIGH — not re-reported.**

`osdb_escapestr` used for user/full_log; alertid is numeric from `time.ftell` on the legitimate path.

### 3. `src/wazuh_modules/` + `wodles/oscap/oscap.py`

- Command line built only from wodle XML (`ossec.conf` / `agent.conf`).
- Unix `wm_exec`: `wm_strtok` + `execve` (no shell). Windows `CreateProcess` still config-only.
- `oscap.py`: argv list, `shell=False`; ElementTree on local oscap ARF tempfile.
- No agent event fields reach `wm_exec`.

### 4. `src/syscheckd/seechanges.c` — `system(diff_cmd)`

Paths are double-quoted; Unix `filter()` escapes `"\`$` `. Local PoC against `/bin/sh -c` with quote/`$()`/backtick/newline/pipe/ampersand/semicolon payloads: **no injection**.

Filename comes from syscheck directory walk (skips `.`/`..`). Default monitored dirs are not world-writable. `doDiff` hostname path issues are excluded separately.

### 5. `src/os_crypto/md5_sha1/md5_sha1_op.c` — `popen`

`popen("%s %s", prefilter_cmd, fname)` leaves `fname` unquoted, but `<prefilter_cmd>` defaults to NULL and requires admin config. Default FIM directories are not world-writable → no default LPE chain. Rejected as incomplete for HIGH/CRITICAL.

### 6. Rootcheck `check_rc_pids.c`, `check_rc_ports.c`, `unix-process.c`

- `ps` path hardcoded `/bin/ps` or `/usr/bin/ps`; PID is integer → `system`/`popen` not attacker-influenced.
- `NETSTAT` formats only protocol string `"tcp"`/`"udp"` and integer port.
- `check_rc_if.c` excluded by task.

## Near-misses (not HIGH/CRITICAL)

| Issue | Why rejected |
|---|---|
| prefilter_cmd unquoted fname | Admin config + writable monitored tree |
| seechanges `..` in configured path | Admin path literal; readdir skips `..` |
| DB_File/RK_File location `/` | Needs missing intermediate dirs under queue/; related PT patterns already known/excluded |
| agent.conf open-scap policy metacharacters | Manager/config write (or excluded UnmergeFiles) |
| wdb_update_pm bind mismatch | Integrity/logic only |

## Evidence anchors

- remoted locmsg: `src/remoted/secure.c:287-294`
- SECURE_MQ: `src/shared/mq_op.c:71-85`
- wdb binds: `src/wazuh_db/wdb_{fim,pm,agent}.c`
- os_dbd location SQL: `src/os_dbd/alert.c:53-76`, `196-207`
- seechanges filter+system: `src/syscheckd/seechanges.c:25-67`, `388-407`
- prefilter popen: `src/os_crypto/md5_sha1/md5_sha1_op.c:41-47`
- rootcheck ps/netstat: `src/rootcheck/check_rc_pids.c:167-169`, `check_rc_ports.c:19-43`, `unix-process.c:27-28`
