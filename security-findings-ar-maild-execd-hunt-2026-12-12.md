# OSSEC/Wazuh scoped hunt — 2026-12-12

Focus: `src/os_maild/`, `src/os_execd/`, `src/os_csyslogd/` (beyond field_add),
`active-response/` (skip ossec-tweeter.sh), `contrib/` (skip ossec2mysql host backticks),
`src/monitord/`, `src/reportd/`, `integrations/`.

Commit reviewed: workspace `master` (`e914a46a`).

## Exclusions honored

GetAlertData alert smuggling; remoted overflows / TCP ErrorExit / verify_msg_id=0;
agentless SSH DES/auto-accept; ossec-tweeter.sh; logcollector snortfull/multiline;
csyslogd field_add overflow; JSON rootcheck; nested-alert decoder / fopen traversal;
rootcheck cache; doDiff UAF/hostname traversal; OS_IsValidIP netmask ACL;
ossec2mysql.pl host backticks; authd pool exhaustion; integratord /tmp predictable files;
already-flagged win_execd CreateProcess quote-break; integrator location/comment RCE;
maild SMTP DATA relay; Windows `.cmd` unquoted `%4` ECHO RCE (prior hunt).

---

## Validated finding

### 1. HIGH — route-null.sh blackholes the default route when srcip is the hostname `default`

| Field | Value |
|---|---|
| **Severity** | HIGH |
| **Location** | `active-response/route-null.sh` |
| **Title** | route-null AR accepts CRAFTED_IP hostname `default` and null-routes the default gateway |

**Description**

`analysisd` only allows active-response `srcip` values matching
`^[a-zA-Z.:_0-9-]*$` (`CRAFTED_IP`). That regex intentionally permits hostnames, and
the literal hostname `default` matches. Stock `firewall-drop.sh` / `host-deny.sh`
still require a `.` or `:` before acting; `route-null.sh` does not. It runs:

```sh
route add ${IP} reject          # Linux
route -q add ${IP} 127.0.0.1 -blackhole   # FreeBSD
```

With `IP=default`, Linux net-tools `route` treats `default` as the default route
(confirmed: non-root `route add default reject` returns `SIOCADDRT: Operation not
permitted`, i.e. the request was parsed and submitted to the kernel). `ossec-execd`
runs as root (setgid only), so the route is installed and outbound traffic is
blackholed. The script’s own delete-path comment warns about removing the default
route, but the add path has no IP validation.

Whenever active response is enabled at install time, `install.sh` always appends
`ar-routenull.template`, so the `route-null` command is registered alongside
host-deny/firewall-drop. Only an `<active-response>` binding is required to arm it
(same enablement class as other shipped AR tools).

**Impact**

Complete network denial of service as root on the manager or agent that executes
the AR: loss of default gateway until reboot or manual route repair. With a
timeout binding, delete runs `route del default reject`, which may or may not
restore connectivity cleanly depending on routing state.

**Attack path**

1. Operator has AR enabled (install registers the `route-null` command) and binds
   it, e.g. level ≥ 6 / specific rules with `location` local/all/defined agent —
   the same pattern used for host-deny/firewall-drop.
2. Attacker controls a registered agent key.
3. Agent emits an alert-capable log whose decoded `srcip` is the hostname
   `default` (CRAFTED_IP allows it; e.g. sshd-style
   `Did not receive identification string from default` via ssh-scan2 `(\S+)` /
   rule 5706 level 6).
4. White-list checks look for IPs/hostname matches; `default` is not in the
   shipped `127.0.0.1` white_list.
5. `OS_Exec` → execd → `route-null.sh add - default …` as root →
   `route add default reject` blackholes the default route.

**Evidence**

- `active-response/route-null.sh:34-42` (add; no dotted-IP/`:` check)
- `active-response/route-null.sh:46-48` (author warning on delete/default route)
- `src/analysisd/analysisd.c:993-1000` (`CRAFTED_IP` allows `default`)
- `src/analysisd/alerts/exec.c:30-36`, `83-92` (srcip passed through to execd)
- `src/os_execd/execd.c:125-128` (setgid only; remains root)
- `src/os_execd/exec.c:174-184` (`execv` of AR script)
- `install.sh:715-724` (always registers `ROUTENULL_TEMPLATE` when AR enabled)
- `etc/templates/config/ar-routenull.template:1-5`
- Contrast: `active-response/firewall-drop.sh:53-57`, `host-deny.sh:88-93`

**Remediation**

- Reject anything that is not a literal IPv4/IPv6 address before calling `route`
  (mirror firewall-drop’s `*.*` / `*:*` case, plus `OS_IsValidIP`).
- Explicitly deny the tokens `default`, `all`, and leading `-` options.
- Prefer `ip route add unreachable <addr>` with a validated address; never pass
  free-form hostnames to `route`.

**Why NEW**

Not in the exclusion list. Prior scoped hunts listed this only as a near-miss
(“not default-bound”). This pass elevates it: (1) install always registers the
command when AR is on; (2) sibling scripts validate address shape and this one
does not; (3) kernel acceptance of `route add default reject` was confirmed on
this host; (4) CRAFTED_IP + missing script checks are the complete chain.

---

## Result summary

**1 NEW HIGH** finding.

No additional NEW MEDIUM+ complete attack chains validated in the remaining
scoped sinks beyond exclusions and already-reported issues.

## Areas checked (no NEW MEDIUM+)

| Area | Result |
|---|---|
| `ossec-slack.sh` `${ALERTFULL}` / PAYLOAD | POSIX parameter expansion does not re-scan `$()` / backticks inside values (FP class; tweeter twin excluded). |
| Linux AR scripts (`firewall-drop`, `firewalld-drop`, `host-deny`, `ip-customblock`, `pf`, `ipfw`, `npf`, `disable-account`) | CRAFTED_IP/USER block shell metacharacters; dotted/`:` checks on fw/deny; `eval` paths not injectable via srcip. host-deny `:allow` sabotage only (not RCE). |
| `src/os_execd` Linux | `fork`+`execv` argv; location unused by stock scripts; no new priv-esc beyond AR script bugs. |
| Windows `.cmd` unquoted `%4` | Already documented in prior hunt; not re-reported. CreateProcess `"` break already flagged. |
| `src/os_maild` | Default Subject truncates at `>`; full_subject/SMS CRLF needs non-default granular + comment control; SMTP DATA relay already flagged. |
| `src/os_csyslogd` | Beyond field_add overflow (excluded): format args are literals; SIEM field/newline injection is integrity-only / non-default `syslog_output`. |
| `src/monitord` | Fixed log paths; report email uses same DATA class as known maild issue; `<reports>` not in shipped default configs. |
| `src/reportd` | stdin/filter CLI; privsep; no agent-facing sink. |
| `integrations/slack\|pagerduty` | `. $ALERTFILE` source RCE already reported (location/comment). |
| `contrib/` | ossec2mysql/ossectop/snorby `host $host` same excluded class; active-list.pl argc≠5 under current execd argv; batch-manager/util admin CLI; ossec2rss uses htmlspecialchars. |
