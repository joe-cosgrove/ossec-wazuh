# OSSEC/Wazuh AR remaining-scripts hunt — 2026-12-21

Focus: remaining active-response scripts after already-reported AR issues
(slack/tweeter quote RCE, route-null `default`, win netsh/restart-ossec `%`
reparse, win_execd CreateProcess quote-break, ipfw_mac `any`/`me`,
firewall-drop/host-deny Wazuh `[id]` local-AR misroute).

Commit reviewed: `8ef2e0ee` tip / tree matching prior AR docs on this branch.

## Exclusions honored (not re-reported)

- ossec-slack.sh / ossec-tweeter.sh double-quote expansion RCE
- route-null.sh hostname `default` null-routes default gateway
- win/netsh.cmd and restart-ossec.cmd unquoted percent expansion
- win_execd.c CreateProcess quote-break from location
- ipfw_mac.sh `any`/`me` IPFW keywords
- firewall-drop.sh / host-deny.sh with Wazuh `[id]` location prefix → manager-local AR

---

## Validated finding

### 1. HIGH — pf.sh accepts PF `self` / `:network` / interface tokens that CRAFTED_IP allows

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `active-response/firewalls/pf.sh` |
| **Title** | PF active response accepts `self:network` / interface `:network` keywords and blackholes LAN traffic |

**Description**

`analysisd` only allows active-response `srcip` values matching
`^[a-zA-Z.:_0-9-]*$` (`CRAFTED_IP`). That regex permits PF table address
tokens that are **not** dotted-quad / IPv6 literals, including:

- `self` — all addresses on all interfaces
- `self:network` — all networks attached to those interfaces (LAN + loopback)
- interface / group names (`en0`, `em0`, `egress`) and `name:network`

Stock Linux `firewall-drop.sh` / `firewalld-drop.sh` reject values that are
neither `*.*` nor `*:*` before calling the firewall. `pf.sh` (selected by
`fw-check.sh` on OpenBSD, FreeBSD with `pf_enable`, and Darwin when `pfctl`
is present — i.e. modern macOS) does **not** validate address shape. On
`add` it runs:

```sh
/sbin/pfctl -t $PFCTL_TABLE -T add ${IP}
```

Documented OSSEC PF rules (`install.sh` `AddPFTable`) are:

```
table <ossec_fwtable> persist
block in quick from <ossec_fwtable> to any
block out quick from any to <ossec_fwtable>
```

OpenBSD / FreeBSD / macOS `pf.conf(5)` state that table addresses may be
interface names, interface groups, or `self`, with `:network` expanding to
attached network prefixes. Adding `self:network` therefore inserts the
host’s LAN (and loopback) prefixes into the blacklist table. The stock
block rules then drop traffic **from** those networks and **to** those
networks — isolating the host from its LAN / gateway until timeout delete
or manual `pfctl -T delete`.

`make install` copies `firewalls/*.sh` into `active-response/bin/`, and
`fw-check.sh execute` (Makefile / debian agent packaging with fw-check
*before* copy) replaces `firewall-drop.sh` with `pf.sh` on PF platforms.
Default `ossec.conf` binds `firewall-drop` at rule level ≥ 6 with
`location=local`. Install prints the `ossec_fwtable` rules whenever PF + AR
are enabled, so a working PF AR deployment has exactly this ruleset.

**Impact**

Network denial of service as root on OpenBSD / FreeBSD-PF / Darwin-PF
agents or managers that execute the AR: LAN (and often default-gateway)
connectivity is blocked for the AR timeout (default 600s), repeatable.
Combined with the known Wazuh remoted `[id] (name) ip` location prefix, a
remote agent event can be misclassified as manager-local AR and fire this
on the manager.

**Attack path**

1. Host is OpenBSD, FreeBSD with PF, or Darwin with `pfctl`, where
   `fw-check.sh` installed `pf.sh` as `firewall-drop.sh` (or operator sets
   `<executable>pf.sh</executable>`). `ossec_fwtable` is configured as
   `install.sh` documents. Default config already binds firewall-drop at
   level ≥ 6.
2. Attacker controls a registered agent key (or local log source).
3. Agent emits an alert-capable log whose decoded `srcip` is
   `self:network` (or `self`, `egress:network`, `en0:network`, …).
   CRAFTED_IP allows all of these. Example:
   `Did not receive identification string from self:network`
   via ssh-scan2 `(\S+)` / rule 5706 (level 6).
4. Default white_list is dotted IP literals only — no match.
5. `OS_Exec` → execd (root; setgid only) → `pf.sh add - self:network …` →
   `pfctl -t ossec_fwtable -T add self:network` → LAN prefixes enter the
   table → stock `block in/out quick` rules isolate the host.

**Evidence**

- `active-response/firewalls/pf.sh:31-35`, `68-79` (no `*.*` / `*:*` check; raw `${IP}` to pfctl)
- Contrast: `active-response/firewall-drop.sh:53-57` (rejects non-address shapes)
- `src/init/fw-check.sh:10-41`, `45-48` (PF platforms → copy `pf.sh` over firewall-drop)
- `src/Makefile:436-442` (install AR scripts then `fw-check.sh execute`)
- `contrib/debian-packages/ossec-hids-agent/debian/patches/01_makefile.patch:50-52`
  (fw-check **before** copy — packaging order)
- `install.sh:878-894`, `1174-1194` (documents `ossec_fwtable` block in/out rules)
- `src/analysisd/analysisd.c:993-1000` (`CRAFTED_IP` allows `self:network`)
- `src/analysisd/alerts/exec.c:30-36`, `83-92` (srcip passed to execd)
- `src/os_execd/execd.c` (`ExecCmd` / `execv` as root)
- `etc/ossec.conf:118-127` (default firewall-drop level ≥ 6 local)
- `etc/ossec.conf:67-71` (white_list IP literals only)
- `etc/ossec_decoders/ssh_decoders.xml:158-162`, `etc/rules/sshd_rules.xml:62-67`
- OpenBSD/FreeBSD/macOS `pf.conf(5)`: table addresses include `self`,
  interface names, and `:network`

**Remediation**

- Reject anything that is not a literal IPv4/IPv6 address before calling
  `pfctl` (mirror Linux firewall-drop’s `*.*` / `*:*` case, plus
  `OS_IsValidIP`).
- Explicitly deny PF tokens: `self`, `egress`, bare interface/group names,
  and any value containing `:network` / `:broadcast` / `:peer` / `:0`.
- Prefer adding only numerically validated addresses to the table.

**Why NEW / distinct from already reported**

- Not ipfw_mac `any`/`me` (different script, different firewall, different
  keywords). On modern Darwin `pfctl` is present, so `fw-check` selects
  **`pf.sh`**, not `ipfw_mac.sh` — this is the live Darwin path.
- Not route-null `default` (different script; route-null not default-bound).
- Not the Wazuh `[id]` local-AR misclassification itself (that is path
  context only); the new bug is PF token acceptance inside `pf.sh`.
- Prior AR hunts checked whether FreeBSD `ipfw.sh` table-add treats `any`
  as a rule keyword (it does not) and stopped; they did not evaluate PF
  `self` / `:network` table address syntax against `CRAFTED_IP`.

---

## Result summary

**1 NEW HIGH** finding.

## Remaining scripts — why not MEDIUM+

| Script | Result |
|---|---|
| `firewall-drop.sh` (Linux / ipfilter / AIX paths) | `*.*` / `*:*` gate rejects `self` / `any` / `me` / `default`. Shell metacharacters needed for `eval` breakout are blocked by CRAFTED_IP. |
| `firewalld-drop.sh` | Same `*.*` / `*:*` gate; rich-rule quotes cannot be broken with CRAFTED_IP charset. |
| `firewalls/ipfw.sh` (FreeBSD table) | `ipfw table N add` expects addr keys; `any`/`me` are rule keywords, not table keys (fails / no mass deny). |
| `firewalls/npf.sh` | Table add of validated-looking strings only; no PF-style `self:network` expansion; not selected by `fw-check`. |
| `host-deny.sh` | Requires a `.` in IP; `self:network` rejected. `host:allow`-style colon sabotage previously rejected (not RCE; libwrap uncommon). |
| `disable-account.sh` | CRAFTED_USER blocks shell metacharacters. Leading `-` is option confusion only. Command defined but **not** default-bound; locking the decoded username is the intended AR when enabled. AIX `chuser ALL` does not mean “all users”. |
| `ip-customblock.sh` | `/` blocked by CRAFTED_IP (no `../` traversal). Not registered in default `<command>` list. `IP=..` → `touch /ipblock/..` is low-impact. |
| `restart-ossec.sh` | Ignores IP/user; only restarts ossec. Not default-bound. |
| `win/route-null.cmd` | Uses `%2` (user slot) as IP; normal AR passes user=`-`, so the dotted-IP findstr fails and the script does not null-route. Not a `default` twin of Unix route-null. CreateProcess / `%` issues already reported on other win scripts / win_execd. |
| Unix `route-null.sh` | Already reported (`default`). |
