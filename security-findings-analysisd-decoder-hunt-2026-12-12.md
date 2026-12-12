# OSSEC/Wazuh analysisd decoder/alerts/dbd hunt — 2026-12-12

Commit reviewed: `e914a46ae3bd9417181c0279e18361fb722163a5` (workspace at hunt start)

## Scope

- `src/analysisd/decoders/` (plugins, syscheck.c, decoder.c, rootcheck, hostinfo)
- `src/analysisd/alerts/` (log.c, exec.c, getloglocation.c)
- `src/analysisd/format/`, `cdb/`, `accumulator.c`
- `src/shared/read-alert.c` remaining issues
- `src/os_dbd/` SQL beyond alertid
- `src/os_xml/`
- Lua under `src/external/lua` as used by the product

## Exclusions honored

- GetAlertData Rule/Alert header smuggling (mechanism)
- JSON rootcheck 30-byte sprintf, trim(NULL), JSON key injection
- nested-alert decoder rule impersonation AND fopen path traversal
- rootcheck MAX_AGENTS cache overflow
- doDiff dangling last_events pointer
- doDiff hostname path traversal into DIFF_DIR

## Validated NEW finding

### 1. HIGH — GetAlertData syscheck filename heap underflow

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `src/shared/read-alert.c` (~415–420) |
| **Title** | Empty “Integrity checksum changed for: '” log line underflows heap via `filename[strlen-1]` |

**Description:** When `issyscheck` is set (alert group contains `syscheck`) and the first log line is exactly `Integrity checksum changed for: '` (33 characters, nothing after the opening quote), `GetAlertData` does `filename = strdup(str + 33)` (empty string) then `filename[strlen(filename) - 1] = '\0'`. With length 0, the subscript wraps and writes one NUL byte immediately before the heap allocation (classic poison-null / underflow).

**Impact:** Heap metadata corruption in every daemon that parses alerts via `GetAlertData` (ossec-dbd, ossec-maild, ossec-csyslogd, ossec-integratord, etc.). Reliable crash under ASan/hardening; plausible code execution with heap grooming as those daemon users.

**Attack path:**

1. Attacker has a registered agent key.
2. Agent emits a multiline `full_log` that (via the already-known GetAlertData header/body smuggling pattern) yields an alert whose group contains `syscheck` and whose first log line is exactly `Integrity checksum changed for: '`.
3. Any enabled alert consumer calls `GetAlertData`.
4. `strdup("")` + `filename[-1] = 0` corrupts the heap.

**Evidence:**

- `src/shared/read-alert.c:236–238` (`issyscheck` from group)
- `src/shared/read-alert.c:415–420` (filename strip)
- `src/analysisd/alerts/log.c:279–333` (writes raw multiline `full_log`)
- ASan replica: `WRITE of size 1` one byte before the 1-byte `strdup` region

**Remediation:** Only strip a trailing quote when `strlen(filename) > 0` (and preferably when the last character is `'`). Reject empty captures. Harden GetAlertData so log-body lines cannot re-enter structured field parsing (addresses the broader smuggling class).

**Why NEW:** Distinct from the reported GetAlertData *smuggling* finding (field confusion → integrator RCE / alertid SQLi). This is a separate memory-corruption bug in the syscheck filename strip. Distinct from nested-alert/rootcheck/doDiff path issues and from JSON rootcheck overflows.

## Negative results (thorough pass)

| Area | Result |
|---|---|
| **syscheck.c fopen(location)** | Same `(name) ip->suffix` shape as RK; `../` needs a non-existent intermediate dir under `queue/syscheck`. Not a complete chain (same near-miss class as prior RK notes). MAX_AGENTS guarded (unlike rootcheck). |
| **syscheck sn_size-=1 on empty saved_name** | Long-line `fgets` split can yield empty `saved_name`; unsigned wrap reads `saved_name[-1]` *inside* `sdb.buf`. Not exploitable OOB. |
| **Plugin decoders (pf/sonicwall/symantec)** | Bounded extracts; sonicwall `strncpy(category,7)` without NUL remains a near-miss (strcmp targets too short). |
| **decoder.c field FPs** | Pointer assignment from regex; no new overflow. |
| **accumulator.c** | Key snprintf bounded; `acm_str_replace` length-capped; hostname NULL not reachable for stock accumulate decoders with agent path. |
| **alerts/exec.c / getloglocation.c** | No new cmdi beyond already-flagged AR/location classification issues; paths use server time, not agent. |
| **format/to_json + json_extended** | Remaining issues are the excluded 30-byte/trim/key/totalResults/strncpy cluster. |
| **cdb/** | Standard cdb bounds checks; list `malloc(vlen)` without NUL needs custom address `match_value` rules (not stock). |
| **os_dbd remaining SQL** | location + PG srcip/dstip already reported; alertid already reported via smuggle. `user`/`fulllog` pass `osdb_escapestr`. MySQL `tld` is `%.2s` (2-char) — not a practical SQLi. rules.c group SQL is local rule XML only. |
| **os_xml/** | Local config parser only; size-capped; no agent-fed XXE/path. |
| **Lua** | Built/installed as `ossec-lua` under `PREFIX/lua/`; **not** invoked by analysisd on agent events (operator binary only). |

## Method

- Traced SECURE_MQ → remoted locmsg → `OS_CleanMSG` → decoder/alert sinks.
- Re-read prior hunt notes and exclusion list; avoided re-reporting.
- ASan PoCs for filename underflow; C replica for syscheck `sn_size` wrap (rejected as in-buffer).
