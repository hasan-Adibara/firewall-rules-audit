# Firewall rules audit: the dangerous rule is the one nobody can explain, because ownership is the control that expired first

Firewall rule audits are usually performed in the wrong direction: read the ruleset top to bottom, flag anything with "any" in it, produce a spreadsheet. I have inherited enough F5 and Sophos estates to know the dangerous rules are rarely the obviously fat ones -- they are the narrow rules added for a migration in 2021, with a source subnet that has since been reassigned, pointing at a management port nobody remembered was reachable. The audit question is not "which rules are too permissive." It is "which rules, if this firewall were honest about intent, would have no owner left." A ruleset is a promise your network makes to every future attacker about what you consider reachable, and most audits only check whether the promise is generous, never whether anyone still remembers making it.

## Rule hygiene is an archaeology problem, not a syntax problem

Every enterprise ruleset is an archaeological site. Migrations, audits, one-off vendor access, an upgrade that carried shadowed rules forward -- each leaves a stratum. On BIG-IP AFM and on Sophos you see the same shape: hundreds of rules where a meaningful fraction match nothing in months of traffic logs, and another fraction are completely shadowed -- unreachable because an earlier rule with the same or broader match already applies. Shadowed rules are more than clutter; they are a lie about your security posture, because an auditor reading the ruleset believes traffic is restricted by the shadowed rule when the effective policy is the earlier one. The first pass of any real audit is ordering analysis, and it is scriptable wherever the ruleset can be exported:

```
# F5 BIG-IP: pull the AFM policy and its rule order
tmsh list security firewall policy /Common/Corp-East rule-order
# Sophos: export the rulebase with hit counters for the observation window
curl -k "https://fw01/api/objects/firewall-rules?expand=hits" \
```
 -H "Authorization: Bearer $SOPHOS_TOKEN" -o rulebase.json
```
```

Then the analysis: for each rule, does any earlier rule fully cover its match space (source, destination, service, zone)? Is there a hit count above zero in the window? Does the source subnet still exist in current routing? Both lists -- the never-firing rules and the shadowed ones -- embarrass someone, and both are where the risk lives, because the effective policy is never the documented one until you have run this pass.

## "Any" is a symptom; stale ownership is the disease

Yes, flag the `any/any` rules. But the rules that actually get networks compromised usually have a specific source, a specific destination, and a port like 3389, 22, or 445 -- with a source subnet that was legitimate three reorganizations ago. The chain I see constantly in internal assessments: a management port reachable from a user VLAN, permitted by a rule written for an admin jump box that was decommissioned, source subnet now assigned to ordinary clients. No rule looks alarming in isolation; the finding only exists when you cross-reference the ruleset against current network reality -- live address assignments, asset inventory, and actual traffic logs. The second-order meaning: a ruleset encodes the org chart of every past restructure, and auditing it against the current org chart is the whole job.

## The platforms fail differently, and the audit has to know it

On BIG-IP the danger is architectural: a virtual server exposed to untrusted networks is an application front door, and the AFM policy layered on it is only as good as the least attentive virtual-server configuration. Management planes are historically where BIG-IP damage happens -- CVE-2020-5902 (TMUI RCE) and CVE-2022-1388 (iControl REST auth bypass) were both unauthenticated paths to the management plane, catastrophic exactly where management was internet-reachable. An F5 rule audit that does not verify where management-plane listeners terminate (the `mgmt` interface versus self-IPs with port lockdown settings) is incomplete. Sophos fails in the opposite direction: the rulebase UI is friendly, so WAN-to-LAN exceptions accrete, and Sophos's own history (CVE-2020-12271 among the 2020 issues) shows the management surface as the problem again. The pattern holds across both: the data-plane ruleset gets audited, the control-plane exposure gets assumed safe. Assume nothing; verify where each plane listens, from the outside.

## Risk scoring must be contextual or it is arbitrary

Every audit template has a risk score and most are arbitrary: "any source" equals high, "specific host" equals low. That scheme misses everything. A rule allowing one vendor IP to reach TCP 443 on one server can be the most dangerous rule in the policy if that vendor IP is a jump host shared by dozens of third parties with no MFA. Risk is a function of destination value, source trust, logging state, and blast radius -- not of wildcard counts:

| Rule property | Surface reading | Contextual reading that changes the score |
|---|---|---|
| narrow source IP to TCP 22 | low | shared vendor bastion, no MFA = high |
| any/any inside a lab zone | high | flat throwaway env, no crown jewels = medium |
| specific subnet to TCP 3389 | low-medium | subnet reassigned to user VLAN = high |
| high-volume rule, zero logs | unknown | unusable post-incident = finding in itself |

The four questions I score with: does the destination hold credentials or data worth having; is the service vulnerable to anything known; would abuse of this rule be visible in logs; and how many hops from this rule to domain admin. A narrow rule with bad answers beats a broad rule with good answers every time.

## The removal plan is the deliverable that changes behavior

The dirty secret of rule audits is that every stale rule you recommend deleting is defended by someone -- "we might need it." The audit that gets implemented comes with a safe removal procedure: disable, wait a logging cycle, then delete, with the traffic evidence attached. Rules that logged zero hits in the observation window get disabled, not deleted; deletions happen after a quiet quarter. Without that sequencing the report gets filed and the ruleset keeps growing, because a firewall policy, like code, needs a deprecation path. The mechanics of disabling differ by platform and the audit should hand the operator exact syntax -- on BIG-IP AFM the rule is removed from the policy's rule-order without deleting the definition, and on Sophos the rule's status is flipped to disabled with its original JSON preserved in the change ticket:
```

```
# F5: detach the rule from enforcement while keeping it for review
tmsh modify security firewall policy /Common/Corp-East rules replace-all-with { existing... }
tmsh save sys config
# Sophos: stage the disable via API and record the change reference
curl -k -X PATCH "https://fw01/api/objects/firewall-rules/<id>" \
 -H "Authorization: Bearer $SOPHOS_TOKEN" \
 -d '{"enabled": false, "comment": "audit-2026-12 zero hits 90d"}'
``````

Logging closes the loop and is the most under-audited element of the stack: a rule without logging is a policy decision with no evidence trail -- you cannot answer, after an incident, whether it was used, by whom, or when it last fired. Turn rule-level logging on for the audit window, let it run, and let the hit counts drive the removal plan; the log volume is temporary and the evidence is permanent.

## Detection: the ruleset is also a sensor

The second-order benefit of consistent logging is that the firewall becomes a detection surface, and the same data that justifies removing a stale rule will occasionally reveal a rule in active use by something nobody can identify -- which is a finding of a different and more urgent kind. What I actually instrument when a client keeps me past the audit: hits on management-service rules (SSH 22, HTTPS 443 to device management addresses) from sources outside the admin subnets, as a standing alert, because that is reconnaissance or worse; new rule creation events (F5 AFM and Sophos both audit administrative changes -- export them into the SIEM, since an attacker with admin access edits policy before anything else); and first-seen traffic on rules that had zero hits in the prior quarter, which is how dormant paths get weaponized. Field note: on a Sophos estate, the staleness analysis surfaced one rule with steady hits from a subnet the client could not attribute -- it turned out to be a former MSP's management range still permitted to the firewall's own SSH, two years after the contract ended. The ruleset knew the org chart better than anyone in the room; the audit's only job was to read it aloud. That is the discipline in one sentence: most audits check whether the promise is generous -- the ones that matter check whether anyone still remembers making it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
