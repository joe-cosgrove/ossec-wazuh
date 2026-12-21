# OSSEC/Wazuh auth/crypto/protocol hunt — 2026-12-21

Commit reviewed: `8ef2e0ee` (master at hunt start)

## Scope

Cryptography, TLS, SSH, secrets, agentless, remoted protocol — thorough pass over:

- `src/agentlessd/` (scripts beyond ASA/PIX DES)
- `src/os_crypto/` (Blowfish CBC, msgs.c MAC/replay, keys.c)
- `src/remoted/`, `src/client-agent/`, `src/addagent/`
- TLS outside authd; Windows crypto; IPsec; hardcoded credentials

## Exclusions honored (do not re-report)

- authd TLS 1.2 / classical suites (`ssl.c`)
- authd enrolls without `-P`; `-P` too-short password; pool exhaustion DoS
- TCP remoted signed length overflow; remoted TCP `ErrorExit` on accept
- agentless ASA/PIX `ssh -c des`
- integrator `/tmp` predictable files; ruleset HTTP zip-slip
- `OS_IsValidIP` dotted-quad netmask ACL bypass
- rootcheck `ifconfig` interface interpolation
- Prior in-repo known: agentless host-key auto-accept; `remoted.verify_msg_id=0` replay; agent-auth no `-v`; Blowfish static IV alone; register_host `chmod 744` (parent `0550` blocks world)

## Result: **1 NEW HIGH**

### 1. HIGH — Agent↔manager Blowfish uses one shared key with no direction binding (manager impersonation)

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `src/os_crypto/shared/msgs.c`, `src/headers/rc.h`, `src/client-agent/receiver.c` |
| **Title** | Remoted secure channel authenticates both directions with the same per-agent key, so key holders can forge manager→agent control messages (`#!-execd`, `#!-up file`) |

**Description**

`CreateSecMSG` / `ReadSecMSG` encrypt and “MAC” (unkeyed MD5 inside the ciphertext) with `keys->keyentries[id]->key` for both agent→manager events and manager→agent control traffic. There is no direction bit, separate manager credential, or asymmetric signature. After decrypt, agents treat any valid `#!-` header as a manager command (`EXECD_HEADER`, `FILE_UPDATE_HEADER`, etc.). Possession of an agent’s key material is therefore sufficient to mint new manager commands for that agent (counter checks only enforce freshness when enabled; they do not bind role).

This is distinct from `verify_msg_id=0` replay (ciphertext reuse without the key) and from static-IV malleability (no practical keyless forge through zlib+MD5). It is the protocol root cause that makes stolen/`client.keys` material fully bidirectional.

**Impact**

Attacker with an agent key who can deliver packets the agent accepts as coming from the manager (UDP source spoof to the connected peer, or on-path MITM of UDP/TCP 1514) can:

- Push `#!-execd …` active responses → root/`LocalSystem` command execution on the agent (default installs ship AR scripts; execd runs privileged).
- Push `#!-up file` / close → shared-config write path (chains with known `UnmergeFiles` / Windows `FILE_UPDATE` issues when those apply).

**Attack path**

1. Obtain agent key: `etc/client.keys` on manager or agent (`0640 root:ossec`), backup/exfil, or enrollment MITM (separate known issue).
2. Build a secure message with the same algorithm as `CreateSecMSG` (MD5 || counters || payload → zlib → Blowfish-CBC with that key), payload e.g. `#!-execd host-deny add …` / `firewall-drop …` matching local `ar.conf` command names.
3. Choose counters greater than the agent’s last received manager counters (or rely on default `verify_msg_id=0`).
4. Inject toward the agent’s remoted socket with manager source (spoof/MITM). Agent `ReadSecMSG` decrypts with the agent key; `IsValidHeader` → `EXECD_HEADER` → Unix/`WinExecdRun` → privileged AR.

**Evidence**

- `src/os_crypto/shared/msgs.c` — `CreateSecMSG` / `ReadSecMSG` single `keys->keyentries[id]->key`
- `src/os_crypto/blowfish/bf_op.c` — static IV CBC (transport; not the forge primitive)
- `src/headers/rc.h` — `CONTROL_HEADER` / `EXECD_HEADER` / `FILE_UPDATE_HEADER`
- `src/client-agent/receiver.c` — decrypt then trust `#!-` as manager commands
- `src/client-agent/receiver-win.c` — same trust on Windows
- `src/remoted/ar-forward.c` — manager wraps AR as `#!-execd`
- `src/os_crypto/shared/keys.c` — `__chash` derives one bidirectional key per agent

**Remediation**

Use separate send/receive keys or an explicit direction field inside a keyed MAC (HMAC-SHA256) verified before interpreting control headers. Prefer authenticated encryption (e.g. AES-GCM) with role-bound keys. Do not treat agent key compromise as “events only.”

**Why distinct from already-reported**

Not in the exclusion list. Not ASA/PIX DES, not authd TLS suite pinning, not TCP length/`ErrorExit`, not `verify_msg_id=0` ciphertext replay, not static-IV-alone. Sister analysis on ossec-hids flagged the same design; this repo’s prior hunts used “stolen key ⇒ manager impersonation” only as a prerequisite for FILE_UPDATE paths and did not file this protocol issue itself.

---

## Checked — no additional NEW MEDIUM+ complete chains

| Area | Notes |
|------|--------|
| Agentless `ssh_generic_diff`, integrity_check_*, foundry | No DES; host-key `yes` already reported via `ssh.exp` / foundry duplicate |
| Agentless `ssh.exp` / `ssh_nopass.exp` / `register_host.sh` | Auto-accept + root `0700` `.ssh` already reported; `chmod 744` blocked by parent `0550` |
| `agentlessd.c` `popen` / `system(diff)` | Host quoted; `options` unquoted — admin `ossec.conf` only |
| Integrity `$args` in remote `find` | Admin `<arguments>`; intentional remote command surface |
| Blowfish static IV / MD5-then-encrypt bit-flips | Without key, zlib+MD5 blocks practical forge; excluded as standalone |
| `verify_msg_id=0` default replay | Still present in `etc/internal_options.conf`; previously reported |
| `addagent` / `OS_AddNewAgent` keygen | Unix `srandom_init` + urandom; local CLI |
| Windows `srandom(time(0))` | Weak nonce only; prior near-miss |
| TLS besides authd | No other production TLS; `ssl-test.c` is test-only `SSLv23` |
| IPsec | No IKE/IPsec stack; `firewall-drop.sh` “ipsec” is AIX filter naming |
| Hardcoded credentials | None in first-party production paths |
| `check_cert` `CN=*` | Needs CA-issued pathological cert; prior near-miss |
| Dynamic `!id!` / `any` IP | Cleartext ID; decrypt still requires that agent’s key |
| PQ / TLS 1.0–1.1 on production | authd pins TLS 1.2 only (already reported classical suites); no TLS 1.0/1.1 production pin |
