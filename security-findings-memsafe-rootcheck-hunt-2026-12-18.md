# OSSEC/Wazuh memory-safety / path / privilege hunt — 2026-12-18

Commit reviewed: `9b28d441dd556d26ae284ed5bd71e22032425e1b` (master)

## Scope

- `src/analysisd/` (analysisd.c, cleanevent.c, decoders, rules, dodiff besides hostname, format, plugins)
- `src/logcollector/` besides read_multiline / read_snortfull
- `src/os_xml/`, `src/os_regex/`
- `src/shared/` (mq_op.c, file-queue.c; read-alert besides filename[-1])
- `src/os_net/`
- `src/remoted/secure.c`, `syslog.c` besides ErrorExit
- DecodeSyscheck, DecodeRootcheck, FTS, lists
- Privilege retention, `os_csyslogd` besides field_add, `os_integrator` besides /tmp
- Format strings, races/TOCTOU

## Exclusions honored

- ossecalert_decoder fopen
- doDiff hostname path
- GetAlertData filename[-1]
- read_multiline / read_snortfull
- csyslogd field_add
- integratord /tmp
- remoted TCP ErrorExit

Also not re-reported: prior flagged issues (TCP length, `!id!` underflow, syslogtcp r_sz=0, doDiff UAF, JSON rootcheck cluster, integrator location RCE, etc.).

## Result: 1 NEW HIGH

### HIGH — DecodeRootcheck `RK_File` unbounded agent cache → global OOB

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `src/analysisd/decoders/rootcheck.c` |
| **Title** | RK_File agent cache has no MAX_AGENTS bound; one agent can OOB-corrupt analysisd |

**Description:** `RK_File` indexes `rk_agent_ips[MAX_AGENTS]` / `rk_agent_fps[MAX_AGENTS]` with a `while (rk_agent_ips[i] != NULL)` loop and, on miss, does `rk_agent_ips[i] = strdup(agent)` with **no** `i < MAX_AGENTS` check. Syscheck’s `DB_File` correctly rejects `i == MAX_AGENTS`; rootcheck does not. After 256 distinct `lf->location` values are cached, the next lookup reads/writes past the array (into `rk_agent_fps` / adjacent BSS). ASan replica with `MAX_AGENTS=4` reports `global-buffer-overflow` on the while condition at full capacity.

**Attack path:**

1. Attacker controls one registered OSSEC agent (compromised endpoint or enrollment).
2. Agent sends 256 encrypted events of the form `9:<unique_suffix>:<rootcheck text>` (ROOTCHECK_MQ). Remoted wraps them as `9:[id] (name) ip-><unique_suffix>:…`; `OS_CleanMSG` sets `lf->location` to `(name) ip-><unique_suffix>`.
3. Each distinct suffix is a new `RK_File` cache entry; `fopen` under `/queue/rootcheck/` succeeds (single path component, no `/` required).
4. The 257th distinct suffix drives `i == MAX_AGENTS`, OOB read/write on the global caches.
5. analysisd memory is corrupted as the analysisd user (`ossecr` after privsep/chroot) → crash (HIDS DoS) or plausible code execution with heap/BSS grooming.

**Impact:** Remote memory corruption in `ossec-analysisd` from a single authenticated agent, without needing 256 real enrollments. Takes down or compromises the manager’s event pipeline.

**Evidence:**

- `src/analysisd/decoders/rootcheck.c:26-27` — arrays sized `MAX_AGENTS`
- `src/analysisd/decoders/rootcheck.c:75-87` — unbounded while + assign
- `src/analysisd/decoders/rootcheck.c:144` — `RK_File(lf->location, …)`
- `src/analysisd/decoders/syscheck.c:205-207` — contrast: bounded
- `src/headers/defs.h:68-69` — `MAX_AGENTS 256`
- `src/headers/mq_op.h:19` — `ROOTCHECK_MQ '9'`
- `src/shared/mq_op.c:71-85` / `src/remoted/secure.c:286-294` — location composition
- ASan: `global-buffer-overflow` in `RK_File` after `MAX_AGENTS` unique keys

**Remediation:** Mirror `DB_File`: if `i == MAX_AGENTS`, log and return NULL. Prefer a hash map keyed by location. Cap distinct locations per agent id.

## Negative results (this pass)

| Area | Result |
|---|---|
| logcollector (nmapg/mysql/pgsql/mssql/djb/command/ossecalert) | Remaining space checks hold; snortfull/multiline skipped |
| Plugin decoders (pf/sonicwall/symantec) | Bounded extracts; sonicwall `category[7]` near-miss only |
| DecodeSyscheck `DB_File` | MAX_AGENTS guarded; `../` needs missing intermediate dir |
| FillEvent after failed DecodeSum | Real `strdup(NULL)` crash but needs non-default `alert_new_files` — below HIGH default-config bar |
| FTS / lists / cdb | Fixed paths; `malloc(vlen)` needs custom address match_value rules |
| os_xml / os_regex | Local/config parsers; size-capped; no remote XXE |
| mq_op / file-queue | No new overflow; alert paths use server date |
| remoted secure/syslog beyond exclusions | Length/`!id!`/ErrorExit already known |
| csyslogd / integratord | field_add and /tmp/shell-source already known |
| Format strings | No `printf(user)` in focus paths |
| Privilege (execd/authd root) | By design / previously noted; no new complete chain alone |
| TOCTOU | Queue/alert dirs ossec-owned; integratord /tmp skipped |

## Method

- Traced SECURE_MQ → remoted locmsg → `OS_CleanMSG` → DecodeRootcheck/`RK_File`.
- Compared rootcheck cache to syscheck’s bounded `DB_File`.
- ASan PoC for OOB at full cache; reviewed prior hunt notes vs this prompt’s skip list.
