# OSSEC/Wazuh scoped hunt — 2026-12-18

Focus: active-response scripts (excl. route-null.sh, win/netsh.cmd, win/restart-ossec.cmd,
ossec-tweeter.sh), contrib (excl. ossec2mysql.pl), integrations/slack+pagerduty beyond
/tmp sourcing, os_execd (beyond CreateProcess quote-break / .cmd reparse), os_crypto
Blowfish HNDL evaluation, os_auth / remoted / client-agent / maild / monitord /
agentlessd (beyond DES/host-key) / win32/ui CreateProcess / analysisd alerts /
hardcoded credentials.

Commit reviewed: `9b28d441dd556d26ae284ed5bd71e22032425e1b` (master).

## Exclusions honored (not re-reported)

route-null.sh `default` blackhole; win CreateProcess quote-break; .cmd reparse /
unquoted `%4`; ossec-tweeter.sh; integrator `/tmp` sourcing RCE; authd TLS 1.2 /
authd.pass / pool exhaustion; remoted TCP ErrorExit / signed length / allowed-ips;
agentless DES + host-key auto-accept; maild SMTP DATA; ossec-slack ALERTFULL FP;
ossec2mysql host backticks; Blowfish static-IV-only near-miss cluster;
verify_msg_id=0; Wazuh `[id]` local-AR misclassification (used only as path context).

---

## Validated finding

### 1. HIGH — ipfw_mac.sh treats CRAFTED_IP hostnames `any`/`me` as IPFW keywords → total traffic deny

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `active-response/firewalls/ipfw_mac.sh` |
| **Title** | Darwin IPFW active response accepts keyword hostnames `any`/`me` and denies all traffic |

**Description**

`analysisd` gates active-response `srcip` with `^[a-zA-Z.:_0-9-]*$` (`CRAFTED_IP`).
That regex intentionally allows hostnames, including the literals `any` and `me`.
Stock Linux `firewall-drop.sh` rejects values that are neither `*.*` nor `*:*`
before calling iptables. The Darwin IPFW script that `fw-check.sh` installs in
place of `firewall-drop.sh` (when `pfctl` is absent) does **not** validate address
shape. On `add` it runs:

```sh
/sbin/ipfw -q add set 2 deny ip from ${IP} to any
/sbin/ipfw -q add set 2 deny ip from any to ${IP}
```

With `IP=any` this becomes `deny ip from any to any` twice — a full bidirectional
drop of all IP traffic. With `IP=me` (IPFW’s “this host’s interfaces” keyword) it
becomes `deny ip from me to any` / `deny ip from any to me` — the same host-wide
isolation. `make install` always copies `firewalls/*.sh` into
`active-response/bin/`, and `src/init/fw-check.sh execute` (Makefile / debian agent
packaging) is designed to replace `firewall-drop.sh` with this script on Darwin
without pfctl. Default `ossec.conf` binds the `firewall-drop` command at rule
level ≥ 6 with `location=local`.

**Impact**

Complete network denial of service as root on the Darwin agent/manager that
executes the AR: all IP traffic is dropped until the IPFW set is cleared or the
timeout delete path removes the matching rules. With the known Wazuh remoted
`[id] (name) ip` location prefix, a remote agent event can be misclassified as
manager-local AR and fire this on the manager.

**Attack path**

1. Host is Darwin where `fw-check.sh` selected `ipfw_mac.sh` as `firewall-drop.sh`
   (no `pfctl`), **or** an operator sets `<executable>ipfw_mac.sh</executable>` for
   the firewall-drop command. Default config already binds firewall-drop at level ≥ 6.
2. Attacker controls a registered agent key.
3. Agent emits an alert-capable log whose decoded `srcip` is `any` or `me`
   (CRAFTED_IP allows both), e.g. sshd-style
   `Did not receive identification string from any` via ssh-scan2 `(\S+)` /
   rule 5706 (level 6).
4. White-list checks do not include `any`/`me`; shipped white_list is IP literals.
5. `OS_Exec` → execd (root; setgid only) → `ipfw_mac.sh add - any …` →
   `ipfw … deny ip from any to any` blackholes the host.

**Evidence**

- `active-response/firewalls/ipfw_mac.sh:51-55` (add path; no `*.*`/`*:*` check)
- Contrast: `active-response/firewall-drop.sh:53-57` (rejects non-address shapes)
- `src/init/fw-check.sh:26-34`, `45-48` (Darwin without pfctl → copy ipfw_mac over firewall-drop)
- `src/Makefile:436-442` (install AR scripts then `fw-check.sh execute`)
- `contrib/debian-packages/ossec-hids-agent/debian/patches/01_makefile.patch:50-52`
  (fw-check **before** copy — intended packaging order)
- `src/analysisd/analysisd.c:993-1000` (`CRAFTED_IP` allows `any`/`me`)
- `src/analysisd/alerts/exec.c:30-36`, `83-92` (srcip passed to execd)
- `src/os_execd/execd.c:125-128` (setgid only; remains root)
- `etc/ossec.conf:118-127` (default firewall-drop level ≥ 6 local)
- `etc/ossec_decoders/ssh_decoders.xml:158-162`, `etc/rules/sshd_rules.xml:62-67`

**Remediation**

- Reject anything that is not a literal IPv4/IPv6 address before calling `ipfw`
  (mirror Linux firewall-drop’s `*.*` / `*:*` case, plus `OS_IsValidIP`).
- Explicitly deny IPFW keywords: `any`, `me`, `all`, and leading `-` options.
- Prefer table-based adds of validated addresses (as FreeBSD `ipfw.sh` does) over
  inlining the attacker string into `from`/`to` rule syntax.

**Why NEW**

Not in the exclusion list. Prior AR hunts assumed dotted/`:` checks covered all
firewall scripts; they only exist on the Linux `firewall-drop.sh` / `firewalld-drop.sh`
paths. Distinct from the reported `route-null.sh` `default` finding (different
script, different keyword, different firewall subsystem). `route-null` is
command-registered but not default-bound; firewall-drop **is** default-bound.

---

## Blowfish remoted HNDL evaluation (not reported)

| Question | Result |
|---|---|
| Blowfish-CBC + MD5-derived key? | **Yes.** `keys.c` `__chash` builds a 48-char ASCII key from `MD5(secret)` ‖ truncated `MD5(MD5(name)‖MD5(id))`. `bf_op.c` encrypts with Blowfish-CBC and a **fixed** IV `fe dc ba 98 76 54 32 10`. Integrity is MD5 over plaintext (not an HMAC). |
| On-path harvest of ciphertext? | **Yes.** UDP/TCP framing is clear; only the payload is Blowfish. Agent keys are **not** carried on this channel (enrollment is separate). |
| Complete harvest-now-decrypt-later without the PSK? | **No.** There is no classical asymmetric KEX to break with a CRQC. Symmetric ~128-bit entropy from `MD5(secret)` is not a near-term Grover target comparable to RSA/ECDH HNDL. Fixed IV + known `!!!!!!!!` padding enables malleability analysis but not key recovery; forged events still need a valid MD5 over zlib plaintext. |
| Decrypt after later `client.keys` theft? | **Yes** for all recorded traffic — static PSK, no PFS — but that is key-compromise retrospective decrypt, not a standalone on-path cryptanalytic chain. |

Prior hunts correctly treated “Blowfish static IV alone” as a near-miss. No new HIGH crypto finding filed for remoted.

---

## Result summary

**1 NEW HIGH** finding.

No additional NEW HIGH/CRITICAL complete attack chains validated in the remaining
scoped sinks beyond exclusions and already-reported issues.

## Areas checked (no NEW HIGH/CRITICAL)

| Area | Result |
|---|---|
| Other AR scripts (`firewall-drop` Linux, `firewalld-drop`, `host-deny`, `ip-customblock`, `disable-account`, `restart-ossec`, `pf`/`npf`/`ipfw` FreeBSD table) | CRAFTED_IP blocks shell metacharacters; Linux fw requires `.`/` :`; FreeBSD `ipfw.sh` table-add does not treat `any` as a rule keyword; host-deny `:allow` sabotage only (prior reject); disable-account not default-bound. |
| `ossec-slack.sh` | Double-quoted `${ALERTFULL}` does not re-parse `$()` (FP class). |
| integrations/slack+pagerduty beyond sourcing | Unquoted post-source expansions are not a second RCE once `. $ALERTFILE` is excluded. |
| Unix `os_execd` | `fork`+`execv` argv; location unused by stock scripts. |
| win32/ui `CreateProcess` | `run_cmd` is dead code; Start/Stop use service APIs; notepad `_spawnlp` uses fixed paths. |
| contrib (excl. mysql) | `ossectop`/`ossec2snorby` `host $alerthost` same excluded backtick class; `ossec2rss` htmlspecialchars; no new remote chain. |
| os_auth / remoted / client-agent | Remaining issues are excluded length/ErrorExit/TLS/pass/pool/verify_msg_id cluster. |
| maild / monitord | DATA relay already flagged; reports reuse same mail path; sign_log is integrity metadata only. |
| agentlessd beyond DES/host-key | `popen`/`system(diff)` host/options from admin config; `.passlist` chmod 744 blocked by parent `0550`. |
| analysisd alerts/log.c | Multiline full_log feeds already-flagged maild/integrator/GetAlertData classes. |
| Hardcoded credentials | No live production secrets; contrib DB password placeholders only. |
