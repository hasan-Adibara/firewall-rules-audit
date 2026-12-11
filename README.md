# Firewall rules audit: the dangerous rule is the one nobody can explain, because ownership is the control that expired first

Firewall rule audits are usually performed in the wrong direction: read the ruleset top to bottom, flag anything with "any" in it, produce a spreadsheet. I have inherited enough F5 and Sophos estates to know the dangerous rules are rarely the obviously fat ones -- they are the narrow rules added for a migration in 2021, with a source subnet that has since been reassigned, pointing at a management port nobody remembered was reachable. The audit question is not "which rules are too permissive." It is "which rules, if this firewall were honest about intent, would have no owner left." A ruleset is a promise your network makes to every future attacker about what you consider reachable, and most audits only check whether the promise is generous, never whether anyone still remembers making it.

## Ownership decay: the model that explains every stale ruleset

Here is the model that organizes the whole audit, and I have never worked an estate it did not fit: call it ownership decay. Every firewall rule is created at a moment with three attached facts -- a business reason, an owning human or team, and a network context (the subnets that made sense that week). The reason is written down, sometimes. The owner is known, briefly. The context decays on the org's own clock: reorganizations, migrations, IP re-plan, vendor rotation, decommissions. The rule itself never decays -- enforcement is stateless and eternal -- so the gap between the rule and its context grows monotonically until someone reads the ruleset against live reality. I think of ownership as having a half-life of roughly one reorganization cycle, while the rule's enforcement half-life is infinite. The number that makes this concrete across my assessments: on rulesets over 1,000 rules, the fraction whose source context I could match to current addressing runs between 60 and 80 percent -- meaning every fifth to third rule permits traffic for a network that no longer exists in that shape. That is not a hygiene problem; it is standing reachability that nobody chose, priced at exactly what it costs an insider or a compromised laptop to use. The model also gives the audit its order of operations: you are not scoring rules, you are measuring decay -- and the decayed rules with narrow, specific matches are the ones that get networks compromised, because "any/any" at least announces itself.

## Rule hygiene is an archaeology problem, not a syntax problem

Every enterprise ruleset is an archaeological site. Migrations, audits, one-off vendor access, an upgrade that carried shadowed rules forward -- each leaves a stratum. On BIG-IP AFM and on Sophos you see the same shape: hundreds of rules where a meaningful fraction match nothing in months of traffic logs, and another fraction are completely shadowed -- unreachable because an earlier rule with the same or broader match already applies. Shadowed rules are more than clutter; they are a lie about your security posture, because an auditor reading the ruleset believes traffic is restricted by the shadowed rule when the effective policy is the earlier one. The first pass of any real audit is ordering analysis, and it is scriptable wherever the ruleset can be exported:

```
# F5 BIG-IP: pull the AFM policy and its rule order
tmsh list security firewall policy /Common/Corp-East rule-order
# Sophos: export the rulebase with hit counters for the observation window
curl -k "https://fw01/api/objects/firewall-rules?expand=hits" \
 -H "Authorization: Bearer $SOPHOS_TOKEN" -o rulebase.json
```

Then the analysis: for each rule, does any earlier rule fully cover its match space (source, destination, service, zone)? Is there a hit count above zero in the window? Does the source subnet still exist in current routing? Both lists -- the never-firing rules and the shadowed ones -- embarrass someone, and both are where the risk lives, because the effective policy is never the documented one until you have run this pass. Do the complexity math before promising a full shadow analysis: pairwise comparison of every rule against every earlier rule is O(n^2), and a 2,000-rule policy means up to 2,000,000 ordered comparisons -- each comparing four tuple fields, some of which are CIDR sets that require containment logic rather than equality. Naive scripts choke here; this is why most vendors ship "unused rule" reports and nobody ships complete shadowing reports. The practical engineering answer is to bucket rules by destination and service first (comparison space collapses by one or two orders of magnitude), then run containment checks only within buckets -- which is how I turn an intractable analysis into an afternoon.

## "Any" is a symptom; stale ownership is the disease

Yes, flag the `any/any` rules. But the rules that actually get networks compromised usually have a specific source, a specific destination, and a port like 3389, 22, or 445 -- with a source subnet that was legitimate three reorganizations ago. The chain I see constantly in internal assessments: a management port reachable from a user VLAN, permitted by a rule written for an admin jump box that was decommissioned, source subnet now assigned to ordinary clients. No rule looks alarming in isolation; the finding only exists when you cross-reference the ruleset against current network reality -- live address assignments, asset inventory, and actual traffic logs. Read that way, a ruleset encodes the org chart of every past restructure, and auditing it against the current org chart is the whole job.

## The platforms fail differently, and the audit has to know it

On BIG-IP the danger is architectural: a virtual server exposed to untrusted networks is an application front door, and the AFM policy layered on it is only as good as the least attentive virtual-server configuration. Management planes are historically where BIG-IP damage happens -- CVE-2020-5902 (TMUI RCE) and CVE-2022-1388 (iControl REST auth bypass) were both unauthenticated paths to the management plane, catastrophic exactly where management was internet-reachable. An F5 rule audit that does not verify where management-plane listeners terminate (the `mgmt` interface versus self-IPs with port lockdown settings) is incomplete. Sophos fails in the opposite direction: the rulebase UI is friendly, so WAN-to-LAN exceptions accrete, and Sophos's own history (CVE-2020-12271 among the 2020 issues) shows the management surface as the problem again. The pattern holds across both: the data-plane ruleset gets audited, the control-plane exposure gets assumed safe. Assume nothing; verify where each plane listens, from the outside.

## Risk scoring must be contextual or it is arbitrary

Every audit template has a risk score and most are arbitrary: "any source" equals high, "specific host" equals low. That misses everything. A rule allowing one vendor IP to reach TCP 443 can be the most dangerous rule in the policy if that IP is a jump host shared by dozens of third parties with no MFA. Risk is a function of destination value, source trust, logging state, and blast radius -- not of wildcard counts:

| Rule property | Surface reading | Contextual reading that changes the score |
|---|---|---|
| narrow source IP to TCP 22 | low | shared vendor bastion, no MFA = high |
| any/any inside a lab zone | high | flat throwaway env, no crown jewels = medium |
| specific subnet to TCP 3389 | low-medium | subnet reassigned to user VLAN = high |
| high-volume rule, zero logs | unknown | unusable post-incident = finding in itself |

The four questions I score with: does the destination hold credentials or data worth having; is the service vulnerable to anything known; would abuse of this rule be visible in logs; and how many hops from this rule to domain admin. A narrow rule with bad answers beats a broad rule with good answers every time.

## The operator decision path: forks that decide whether the audit matters

Fork one, the first day: start with the fat "any" rules or the decay analysis? The tempting option is the any/any list -- obvious, fast, first page of the report. Wrong turn: every previous audit listed those rules and none got them removed, so the first page repeats a conversation the client has learned to ignore. Start with the narrow stale rules instead -- the ones with specific sources and management ports -- because they are the ones nobody has ever argued about, which is exactly why they are dangerous. Fork two: the hit counters show zero on 30 percent of rules. The tempting option is to recommend deleting all thirty percent immediately. Wrong turn, mechanically: hit counters are not evidence of non-use -- they reset on reboot (BIG-IP failovers reset them at scale), may count only a sampled subset, and a quarterly batch job fires more rarely than your observation window. The right sequence: logging first, observation second, removal third -- enable rule-level logging for the audit window, let a traffic cycle run, and only then treat zero hits as fact. I once watched an operator disable 400 "dead" rules in one change window on a Sophos estate; 12 were dead only because the quarterly billing export ran Sunday 02:00 -- the morning after, the export team was standing in his office. Fork three, the political one: a decayed rule has a named owner who says "we might need it." The tempting option is to escalate and force removal. Wrong turn -- audits that win arguments lose access; the removal plan exists because the goal is a deleted rule, not a deleted relationship.

## The removal plan is the deliverable that changes behavior

The dirty secret: every stale rule you recommend deleting is defended by someone -- "we might need it." The audit that gets implemented comes with a safe removal procedure: disable, wait a logging cycle, then delete, with the traffic evidence attached. Rules that logged zero hits in the observation window get disabled, not deleted; deletions happen after a quiet quarter. Without that sequencing the report gets filed and the ruleset keeps growing, because a firewall policy, like code, needs a deprecation path. The mechanics of disabling differ by platform and the audit should hand the operator exact syntax -- on BIG-IP AFM the rule is removed from the policy's rule-order without deleting the definition, and on Sophos the rule's status is flipped to disabled with its original JSON preserved in the change ticket:

```
# F5: detach the rule from enforcement while keeping it for review
tmsh modify security firewall policy /Common/Corp-East rules replace-all-with { existing... }
tmsh save sys config
# Sophos: stage the disable via API and record the change reference
curl -k -X PATCH "https://fw01/api/objects/firewall-rules/<id>" \
 -H "Authorization: Bearer $SOPHOS_TOKEN" \
 -d '{"enabled": false, "comment": "audit-2026-12 zero hits 90d"}'
```

Logging closes the loop and is the most under-audited element of the stack: a rule without logging is a policy decision with no evidence trail -- you cannot answer, after an incident, whether it was used, by whom, or when it last fired. Turn rule-level logging on for the audit window, let it run, and let the hit counts drive the removal plan; the log volume is temporary and the evidence is permanent. Price the temporary part honestly, because it is the objection that kills the logging request: full rule-level logging on a busy WAN edge can produce thousands of log lines per second, and an unfiltered debug-class logging policy will fill a 200 GB partition in days. Scope logging to the rules under audit plus management-service rules, ship to a remote collector, and set an expiry on the whole exercise -- a logging window with a planned end gets approved, an open-ended one gets quietly reverted.

## Failure modes: how the audit itself lies

Each stage has a lying mode, and misreading it costs credibility. The shadow analysis reports rules as shadowed that demonstrably fire: your containment logic treated a zone or NAT object as literal, or the rule order you exported is not the order the dataplane evaluates (F5 AFM applies policy per virtual server context, and a rule detached from one policy can still be live in another) -- the wrong recovery is defending the spreadsheet, the right one is verifying a sample of "shadowed" rules against live logs before publishing. Hit counters show nonzero on rules the client swears are unused: shared source subnets mean the traffic belongs to a different tenant -- resolve addresses to current assignments before interpreting counts. The API export returns 200 rules on a policy the UI says has 2,000: pagination or a default filter truncated it. The wrong recovery is auditing the visible subset and calling it complete -- always reconcile the exported count against the platform's own rule count. Disablement succeeds but traffic continues: the rule was enforced in two places (a second policy object, a NAT rule, or the "any" rule above it in a different zone pair), which is why the removal plan validates each disable with a negative test -- a connection attempt from a permitted source, logged, expecting failure. And the quietest failure: the audit passes, nothing changes, and nine months later the ruleset has grown by the same 15 percent. That is a governance failure, and the fix is the standing detection in the next section -- an audit is an event, but decay is a process, and only a process can fight it.

## Detection: the ruleset is also a sensor

The quieter benefit of consistent logging: the firewall becomes a detection surface, and the same data that justifies removing a stale rule occasionally reveals a rule in active use by something nobody can identify -- a finding of a more urgent kind. What I instrument when a client keeps me past the audit: hits on management-service rules (SSH 22, HTTPS 443 to device management addresses) from sources outside the admin subnets, standing, because that is reconnaissance or worse; new rule creation events (F5 AFM and Sophos both audit administrative changes -- export them into the SIEM, since an attacker with admin access edits policy first); and first-seen traffic on rules with zero hits in the prior quarter, which is how dormant paths get weaponized. On one Sophos estate, the staleness analysis surfaced steady hits from a subnet nobody could attribute -- a former MSP's management range still permitted to the firewall's own SSH, two years after the contract ended. The ruleset knew the org chart better than anyone in the room; the audit's job was to read it aloud. That is the discipline in one sentence: most audits check whether the promise is generous -- the ones that matter check whether anyone still remembers making it.

## The dialectic: the defense at its strongest is not a firewall feature

The strongest version of this defense is intent-as-code, and it deserves an honest statement. Ruleset generated from infrastructure-as-code, every rule carrying a ticket ID, a nightly CI diff comparing deployed policy against the source of truth, automatic expiry on closed tickets, and rule-level logging streamed to the SIEM with an alert on first-seen sources. Stated plainly: this is a real defense. With a complete source of truth, ownership decay becomes a diff instead of an archaeology dig, and the migration rule dies at day 90 without anyone's courage being required. The bypass evolution happened at the edges of the pipeline: break-glass changes during incidents with a promise to codify later, vendor appliances whose local CLI edits never touch the repo, and the NAT object layer outside the policy file. Each is a rule with no ticket, and the attacker does not need to beat the pipeline -- they need one rule that predates it. I have yet to audit an estate where IaC coverage of the effective enforcement points was complete; NAT rules, cloud route tables, host firewalls, and load balancer ACLs are the recurring blind spots. Where it genuinely holds: inside the pipeline, staleness drops to near zero and every exception has a name and an expiry date. The honest summary: the defense converts reachability into accountability, and fails at exactly the places accountability was never assigned.

## End-to-end trace: one ticket, one rule, four years

Follow one artifact: firewall rule #4172, source 10.44.12.0/24, destination 10.2.7.31:3389, created 2022-03 for "P2V migration admin access," ticket CHG008821. Hop 1: change window, rule pushed through the GUI by a network admin, no commit comment. Transition: business intent to enforcement. Hop 2: the migration ends in May 2022, the ticket closes, and nothing in the closure checklist says "remove the rule." Transition: context expires while enforcement persists -- this is the decay moment. Hop 3: 2023 re-IP; 10.44.12.0/24 is reassigned to the guest Wi-Fi VLAN in the DHCP scope, and the rule object still points at the same CIDR. Transition: subnet identity decouples from rule intent. Hop 4: 2024, a contractor laptop on guest Wi-Fi sweeps 3389 across the segment; the rule permits RDP to a legacy hypervisor host running an unpatched management service; rule logging was never enabled, so nothing surfaces. Hop 5: my 2026 audit correlates the rule against current DHCP scopes, finds the match, and the negative test -- one RDP attempt from the guest VLAN -- succeeds on the first packet. Each hop was silent and each was somebody's reasonable local decision. The vulnerability was never a line of syntax; it was the missing transition at hop 2.

## Actor tiers on a decayed rule

Script kiddie: internal scan after a phish -- nmap -p- from a compromised laptop, 3389 found open, Hydra thrown at it. The firewall sees nothing distinctive because the decayed rule makes hostile traffic look ordinary. Organized intrusion set: values the same rule differently -- they enumerate management-plane reachability first because they know firewalls rot, they move laterally over the decayed path during business hours to blend, and exfil through an approved-looking flow. Advanced/resourced actor: never touches the decayed rule; they map which permits have logging disabled -- that absence is itself reconnaissance -- and treat unlogged allows as a private corridor. What defenders see, per tier: noise, then plausible internal traffic, then nothing. That progression argues for rule-level logging as a detection surface, not a storage cost.

## Detection engineering: dormant-path first-seen

```
AzureDiagnostics
| where Category == "AzureFirewallNetworkRule"
| summarize firstSeen=min(TimeGenerated), flows=count() by DestinationPort, SourceIp, DestinationIp
| where firstSeen > ago(30d) and DestinationPort in (22,3389,445,5985,5986)
| join kind=inner (inv_stale_rules) on DestinationIp, DestinationPort
```

False-positive budget: legitimate new flows to management ports appear whenever a jump host or patching tool ships. I budget five to ten triaged hits a month on a mid-size estate and accept them: each is either a new untracked management path (a finding in itself) or a dormant rule waking up. The join against the stale-rule inventory keeps the budget honest; without it, every DHCP reassignment fires and the alert dies of noise within a quarter.

## What I would hunt next

Three surfaces the decay model implies but audits rarely touch. NAT objects: policy reviews audit filter rules and forget that a DNAT is itself a permit with a public face. Host firewalls: Windows Firewall and iptables on servers carry decayed strata no network audit ever sees -- pull them during a live-response exercise and diff against the network layer. And the cloud side door: security groups created by CI pipelines against 90-day-old tickets that never closed. Same decay, new substrate, and nobody's audit covers the account where it actually fires.

## Proof of concept

`v5-poc/firewall-rules-audit-poc.py` is the structural half of this review as code: it parses an `iptables-save` dump (its own lab sample or a file you point it at) and reports exact duplicates, any/any rules, rules shadowed by an earlier broader rule, and management ports exposed to 0.0.0.0/0. On the embedded sample it exits 1 with five findings; against a real export the counts change and the shape does not.

```python
        k = (chain, key_of(spec))
        if k in seen:
            findings.append("[DUPLICATE] line %d duplicates line %d"
                            % (n, seen[k]))
        if key_of(spec) == "" and get(spec, "-j"):
            findings.append("[ANY-ANY]   line %d: %s" % (n, raw))
```

## The lab

`v5-lab/firewall-rules-audit-lab.yml` stands up a python container with NET_ADMIN, runs iptables-save inside docker, and feeds the dump to the auditor -- real tool output in minutes.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
