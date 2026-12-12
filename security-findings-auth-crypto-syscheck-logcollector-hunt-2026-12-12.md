# OSSEC/Wazuh scoped security hunt — 2026-12-12

Commit reviewed: `e914a46ae3bd9417181c0279e18361fb722163a5` (master at hunt start)

## Scope

- `src/os_auth/` (authd TLS, enrollment)
- `src/os_crypto/` (Blowfish, MD5, shared msgs)
- `src/remoted/` (beyond already-reported overflows, ErrorExit, replay)
- `src/client-agent/`
- `src/addagent/`
- `src/syscheckd/`
- `src/logcollector/` (beyond snortfull and multiline)
- TLS/SSH/IPsec outdated protocol versions / missing post-quantum KEX

## Exclusions honored (do not re-report)

- remoted `!id!` UINT_MAX overflow
- syslog TCP `OS_RecvTCPBuffer` overflow (`r_sz` always 0)
- remoted TCP `ErrorExit` on accept / FD exhaustion
- `remoted.verify_msg_id=0` replay
- authd pool exhaustion exit
- agentless SSH host-key auto-accept
- ASA/PIX `ssh -c des`
- `OS_IsValidIP` dotted-quad netmask ACL bypass
- integratord `/tmp` files
- Blowfish-as-transport alone (replay-related); no standalone “Blowfish is weak”

Also not re-filed (prior hunts already flagged): authd open enrollment without `-P`; agent-auth missing TLS verify without `-v`; authd password cleartext log; authd `SSL_read` missing NUL; `UnmergeFiles` path traversal; Windows `FILE_UPDATE` backslash escape; agent TCP length unchecked; csyslogd `field_add_*`; doDiff hostname path write.

## Result: **NONE**

No **NEW** validated MEDIUM/HIGH/CRITICAL findings with a complete attacker→impact chain in this scope beyond already-reported issues.

## What was traced

### os_auth (enrollment / TLS)

- `main-server.c`: `use_pass` defaults to 0 (open enrollment) — already HIGH.
- Password path (`-P`): `AUTHDPASS_PATH` or `__generatetmppass()`; random password logged via `verbose` — already HIGH.
- Enrollment returns `OSSEC K:'…'` for newly created agents only; no disclosure of existing keys.
- Duplicate-name suffixing; `-i` IP bind; `-f` force-replace uses `OS_AgentAntiquity` (intentional operator feature; `-f 0` / `antiquity < 0` are aggressive but config-gated, not a default remote bypass).
- Concurrent `OS_AddNewAgent` TempFile/rename race: enrollment integrity/DoS, not silent key takeover of a live agent without `-f`.
- Child stays root after chroot (pairs with known unterminated `SSL_read` DoS) — already near-miss / prior.
- `ssl.c`: production path uses `TLSv1_2_method()` + `SSL_OP_NO_SSLv2`; cipher list `ALL:!ADH:!LOW:!EXP:!MD5:@STRENGTH`. Not TLS 1.0/1.1. No production pin to outdated protocol versions.
- `ssl-test.c` uses `SSLv23_method` — test-only (omit).
- Peer verify only when `-v` / CA set (`SSL_VERIFY_PEER`); client hostname/IP check in `check_cert.c` is sound when enabled; default without `-v` — already HIGH MITM.
- No PQ/hybrid KEX API in this OpenSSL usage; classical-only is not “disabling PQ where available.”

### os_crypto / remoted secure channel

- `msgs.c` / Blowfish CBC static IV: malleability does not yield a forge path beyond excluded replay (`verify_msg_id` default 0).
- MD5-inside-ciphertext integrity; counter logic correct when verify enabled.
- `keys.c` / `pass_empty_keyfile=1`: keeps remoted up with empty keys; helper for open authd, not standalone bypass.
- Dynamic `!id!` / IP allow paths re-checked; UINT_MAX case excluded.
- TCP framing: remoted upper-bound only (signed length) and agent unchecked length — already reported.
- `ErrorExit` on `accept` / `epoll_ctl` under FD pressure — already reported class.

### client-agent / shared config push

- `receiver.c` / `receiver-win.c` / `start_agent.c`: TCP length pre-auth overflow — already HIGH.
- `FILE_UPDATE` sanitizes `/` and leading `.` only; Windows `\` escape — already HIGH.
- `UnmergeFiles` unsanitized member paths — already HIGH.
- Manager `MergeAppendFile` embeds **basename** only; stock merge cannot plant `../` (hand-crafted `merged.mg` required).
- Control-message file push limited to manager `etc/shared` listing; agent cannot request arbitrary paths.
- AR forward reads Unix `ARQUEUE` at `0660` (ossec group) — local same-group trust, not remote.

### addagent

- `OS_IsValidName` allowlist `[A-Za-z0-9._-]`, length 2..128; rejects `/`.
- Name `..` can skew some path joins one level; limited blast, enrollment-gated; prior near-miss.
- Key import/export are local admin CLI paths.

### syscheckd

- `create_db.c` `PATH_MAX - dir_size - 2` size_t underflow is a real bug at `dir_size >= PATH_MAX-1`, but unreachable on Linux for creatable dir+child paths (prior measurement ~4093 vs threshold 4095).
- `seechanges_createpath` / `report_changes`: `filter()` escapes shell metacharacters before `system(diff)`; `..` components need unusual watched names; not default `check_all`.
- `prefilter_cmd` → `popen("%s %s", cmd, fname)` unquoted filename injection **if** admin sets `<prefilter_cmd>`; default NULL; default FIM dirs not world-writable — no default LPE chain.
- Directory symlink recursion: `lstat` so symlink-dirs are not followed as directories.
- Realtime inotify path joins are bounded; NULL hash miss is local DoS only.

### logcollector (excl. snortfull / multiline)

- `command` / `full_command` → `popen`; `remote_commands` defaults to **0**; agent.conf remote command entries ignored unless operator enables the define.
- `read_nmapg`, `read_mysql_log`, `read_postgresql_log`, `read_mssql_log`, `read_djb_multilog`, `read_ossecalert`, `read_syslog`: room checks / truncation present; no new signed-size `strncat` underflow class beyond excluded snortfull.
- Location/alias strings used as MQ locmsg only (not shell).

### Weakened cryptography (TLS/SSH/IPsec / PQ)

- Production authd: TLS 1.2 only.
- No first-party IPsec.
- Agentless weak `ssh -c des` and host-key auto-accept already reported.
- Symmetric/hash weakness (Blowfish, MD5) omitted per scope unless a new complete chain (none found).
- No code path that disables available post-quantum hybrid KEX.

## Near-misses (rejected this pass)

| Candidate | Why not MEDIUM+ |
|-----------|-----------------|
| authd `-i -f` IP force-replace / `antiquity < 0` | Operator-enabled; docs describe force-add; needs password when `-P` set; without `-P` open enrollment already covers enrollment |
| authd keyfile parallel rename race | Lost enrollment line / DoS, not clean impersonation of a keyed agent |
| `prefilter_cmd` popen fname injection | Requires admin prefilter + writable monitored tree |
| create_db PATH_MAX underflow | Unreachable on stock Linux path limits |
| seechanges `..` under DIFF_DIR | Needs `report_changes` + exotic path; shell filtered |
| Agent name `..` path skew | Limited; name gated by `OS_IsValidName` |
| Cipher list allowing older TLS ciphers under TLS 1.2 | Symmetric suites omitted; not outdated protocol pin |
| AR Unix queue local inject | Requires ossec-group local access |
| Blowfish fixed-IV bit-flip | MD5 checksum blocks forge; collapses into excluded replay class |

## Method

Static call-chain review of the listed trees against prior hunt artifacts in-repo and automation memory; confirmed exclusions still match source; no live exploit lab (manager/agent not required for negative result).
