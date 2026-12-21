# OSSEC/Wazuh scoped hunt — 2026-12-21

Commit: `8ef2e0ee88840684be07cb79775df983ce4500da` (workspace at hunt start)  
Scope: `src/wazuh_db/`, `src/wazuh_modules/`, `wodles/oscap/oscap.py`, `src/analysisd/` (JSON/decoders beyond prior reports), `src/monitord/`, `src/reportd/`, `src/util/`, `contrib/` (excluding already-reported `ossec2mysql.pl` / `ossec2mysqld.pl` / `ossectop.pl`)  
Classes: SQLi, unix-socket authz, command injection, path traversal, XXE/unsafe XML, log-rotation abuse, JSON SIEM break  
Require: validated MEDIUM/HIGH/CRITICAL with complete attacker→impact chain

## Result: 2 NEW findings

| # | Severity | Title |
|---|----------|-------|
| 1 | HIGH | `contrib/ossec2snorby/ossec2snorby.pl` — shell RCE via unsanitized `host $host` |
| 2 | HIGH | `contrib/active-list.pl` — MySQL injection via unanchored IP “validation” + no exit |

---

### 1. HIGH — ossec2snorby `host2ip` command injection

**Location:** `contrib/ossec2snorby/ossec2snorby.pl:563-597` (`host2ip`), callers at `:266` (`$alerthost`) and `:296` (`$user`)

**Title:** Alert `User:` / hostname fields interpolated into Perl `` `host $host` `` → shell RCE when `resolve=1` (default).

**Attack path:**

1. Operator deploys `ossec2snorby.pl` (contrib) with default `resolve=1` (documented recommended config at lines 70–75, 141).
2. Attacker causes an alert that carries a malicious `User:` value **without** a parseable `Src IP:` IP (so `$srcip` stays undef and the user→DNS branch runs):
   - Windows EvtLog decoder extracts `user` with `(\.+)` and often has **no** `srcip` (`etc/ossec_decoders/windows_decoders.xml:410-416`).
   - Failed logon / account probes: attempted username is remotely attacker-controlled.
   - PAM `session opened for user (\S+)` also sets user without srcip (`pam_decoders.xml:57-61`).
3. Parser sets `$user` from `User: (.*)$` (`:370-371`) or from `User Name: (\S+)` inside `full_log` (`:377-379`).
4. End-of-record logic (`:280-298`): if `$srcip` undefined and `$user` defined → `host2ip($u)`.
5. `host2ip` runs `` $CMD=`host $host 2>/dev/null | …` `` / `` `host $host.$domain.` `` with **no** shell escaping (`:574`, `:591`).
6. Payload examples: `` evil`id` ``, `evil;id`, `evil$(id)` → RCE as the ossec2snorby process user.

**Evidence:** Local PoC of the exact qx pattern created `/tmp/ossec-user-rce` via `` user=evil`touch …` ``.

**Distinctness:** Not the excluded `ossectop.pl` / `ossec2mysql*.pl` findings — different contrib consumer, same bug class, still enabled by default `resolve=1` and a cleaner `User:` path (Windows/PAM) than hostname-only resolution.

---

### 2. HIGH — active-list.pl SQL injection

**Location:** `contrib/active-list.pl:45-82`

**Title:** Unanchored IPv4 regex + missing `exit` after invalid IP; IP / resulting SQL built with string concat into MySQL.

**Attack path:**

1. Admin configures `active-list.pl` as an active-response command (contrib AR → MySQL “suspicious IP” table).
2. `execd` invokes: `active-list.pl add <user> <ip> <alertid> <ruleid> …` (`src/os_execd/execd.c:356-383`, `src/analysisd/alerts/exec.c:83-92`).
3. Script takes `$ipAddr = $ARGV[2]` and “validates” with:
   `m/^(\d\d?\d?)\.(\d\d?\d?)\.(\d\d?\d?)\.(\d\d?\d?)/` — **no end anchor** (`:45-50`).
4. Payload `1.2.3.4"; DROP TABLE ip_addresses;--` matches octets 1..4, all ≤255 → accepted.
5. Else branch for non-IP strings logs “Invalid IP” but **does not exit** (`:51-53`) → same SQL path.
6. Queries concatenate `$ipAddr` into double-quoted SQL (`:61`, `:65`, `:71`, `:78`):
   `SELECT … WHERE ip = "$ipAddr"` / `INSERT … VALUES ("$ipAddr", …)`.
7. Impact: read/modify/delete rows in the active-list DB (and further statements if MySQL multi-statements allowed).

**Evidence:** PoC of the copied validator produced:
`SELECT ip FROM ip_addresses WHERE ip = "1.2.3.4"; DROP TABLE ip_addresses;--"`

**Srcip control:** Requires an event where `lf->srcip` (or argv-shifted field) carries the payload — e.g. decoder `\S+` srcip from attacker-influenced log content, or space-bearing `dstuser` shifting AR argv (Windows `(\.+)` usernames). Not default-on, but complete when this contrib AR is enabled.

---

## Areas reviewed — not exploitable as NEW MEDIUM+

### `src/wazuh_db/`
- In-process SQLite library only — **no** listen unix socket / HTTP API in this tree.
- All first-party SQL in `wdb_{fim,pm,agent}.c` is static + `sqlite3_bind_*`.
- Agent DB path `var/db/agents/%03d-%s.db`: name from remoted keystore; enrollment `OS_IsValidName` = `[A-Za-z0-9._-]` rejects `/`.
- Agent controls only SECURE_MQ suffix after `->`; locmsg id/name/ip from keys (`remoted/secure.c`, `mq_op.c`).

### `src/wazuh_modules/` + `wodles/oscap/oscap.py`
- Command line built only from wodle XML (`ossec.conf` / `agent.conf`).
- Unix `wm_exec`: `wm_strtok` + `execve` (no shell). Windows `CreateProcess` still config-only.
- `oscap.py`: argv list, `shell=False`; `ElementTree` on local oscap ARF tempfile (no external XXE entity expansion in this CPython ET usage for attacker-supplied policy without config write).

### `src/monitord/`
- Compression/sign paths use fixed date/month/`ossec-alerts` style names only (`manage_files.c`, `compress_log.c`) — no attacker-named files.
- `generate_reports.c` temp file `/logs/.report-<pid>.log`; email path is the same SMTP DATA class already reported for maild (not re-reported).

### `src/reportd/` + `src/util/`
- CLI/report filters from argv/config; no shell/SQL sinks on alert fields.
- `syscheck_control` / `rootcheck_control` / `agent_control`: agent IDs checked against keystore; paths under fixed dirs.

### `src/analysisd/` JSON / remaining decoders
- `Eventinfo_to_jsonstr` / `jsonout_output_*` use `cJSON_AddStringToObject` (proper escaping) — no raw NDJSON break via unescaped quotes/newlines in string values.
- Rootcheck JSON compliance key injection (`json_extended.c` `W_JSON_ParseRootcheck`) can add odd keys from agent text matching a tight `[A-Za-z0-9_]*` regex — integrity noise only; not clearly SIEM-breaking RCE/authz.
- Decoder plugins: `ossecalert` path traversal already reported; `pf`/`sonicwall`/`symantecws` extract fields without new shell/SQL sinks; `RK_File`/`DB_File` location fopen patterns already known/excluded.

### Other `contrib/`
- `ossec_report_contrib.pl`, `compile_alerts.pl`, `zeromq_pubsub.py`, `ossec2rss.php` (htmlspecialchars), `iis-logs.bat`, `add_localfile.sh` / `util.sh` (admin CLI; domains regex-gated for adddns/addsite) — no new complete remote chains at MEDIUM+.
