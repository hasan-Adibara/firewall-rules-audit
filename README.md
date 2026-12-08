# Firewall Rules Audit Framework

Firewall rulebases grow monotonically. Changes are added for projects, projects end, rules remain, and after a few years the rulebase is an archaeological record of the organization rather than a security control. This framework is how I audit rulebases at scale (F5 BIG-IP, Sophos, and generic stateful firewalls) and produce a cleanup worklist that change control will actually accept.

## The audit questions

The audit is five questions, in order. Are there rules with "any" as source, destination, or service beyond documented exceptions, and does each exception have an owner and a review date? Which rules have never been hit, where hit counts or logging allow the question, and which rules are shadowed by broader rules above them? Which rules break the documented segmentation design, which is the mismatch between the architecture diagram and the enforced reality? Are management interfaces reachable from zones they should never be reached from? Do NAT rules leak internal addressing to external interfaces? Each question is answerable from the rulebase plus flow data, and each maps to a report section. The discipline is refusing to answer any of them from memory; the export is the evidence.

## Risk scoring model

A raw export of two thousand rules is not a deliverable; a ranked worklist is. I score each rule on four axes. Direction and zone pair: untrust to trust scores higher than trust to DMZ. Specificity: any/any scores highest, specific-to-specific scores lowest. Service risk: management protocols, RDP, SSH, and database ports weigh more than web traffic. Documentation quality: unnamed or undocumented rules score higher, because undocumented access is unmanaged access. The composite ranks the worklist, and the ranking is the product. The scoring is deliberately simple so a firewall admin can recompute it after cleanup; a model only the consultant can run does not survive the engagement.

## F5-specific notes

On BIG-IP the rulebase is only half the surface. iRules are code executing in the data path, and I inspect them for dangerous string operations, unvalidated redirects, and unsafe Tcl that turns a load balancer into an accidental application layer. SSL profile hygiene is the second check: TLS version floors, cipher selection, and whether any profile still negotiates legacy ciphers that client-side scanning will eventually flag. The third is exposure mapping: which virtual servers are internet-facing, what they proxy to, and whether the pool members contradict the segmentation design. Some of the worst findings I have delivered were a virtual server that quietly exposed an internal service to the internet through a "temporary" iRule.

## Sophos-specific notes

On Sophos the productive check is the zone and inter-zone matrix versus actual policy: the mismatches are usually the finding. Web filtering exceptions deserve their own pass, because an exception list nobody has reviewed since implementation is an exfiltration channel with a documented approval trail. Firewall rule hygiene also interacts with NAT and SD-WAN configuration in ways the documentation rarely captures, so I verify enforcement with test connections from each zone pair rather than trusting the policy view.

## What scanners miss

Automated rule analyzers catch shadowed and unused rules reasonably well and miss everything contextual: the rule that was safe when written and became dangerous when the destination subnet was repurposed, the hit counts that look active because a monitoring system polls through the firewall hourly, and the change process failure that no rule analysis sees. The human part of the audit is interviewing the firewall admin about which rules they are afraid of; the answer reliably identifies the top of the risk list.

## Detection and reporting angle

The report delivers the ranked worklist with per-rule disposition: remove, tighten, document, or accept with expiry. Removal proposals are batched into change windows with a rollback plan, because the classic failure of rule cleanup is an application breaking and the program dying with it. Reference CIS Control 4 (secure configuration) and the vendor hardening guides per finding. Where logging permits, recommend hit-count based automation so the next audit starts from data instead of archaeology.

## Scope and authorization

This audit is read-only against rulebases and management interfaces you are authorized to assess, with any enforcement testing (test connections across zone pairs) agreed in advance with operations. The framework assumes change control participation, because the deliverable only matters if the cleanup ships.