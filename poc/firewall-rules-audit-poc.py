#!/usr/bin/env python3
# LAB-ONLY / DEFENSIVE. A rulebase auditor: feed it an `iptables-save` dump (or
# the embedded sample from your own lab firewall) and it flags the rule decay
# patterns that show up in every audit -- any/any rules, exact duplicates, rules
# shadowed by an earlier broader rule, and management ports open to 0.0.0.0/0.
# Run it on config files YOU own. It sends no packets anywhere.
#
# What it proves: most rulebase risk is structural and finds itself in seconds
# with a parser -- the same findings a manual review takes a day to reach.
#
# Expected output shape:
#   == firewall-rules-audit report ==
#   [DUPLICATE] line 14 duplicates line 9
#   [SHADOWED]  line 21 (-A INPUT -p tcp --dport 22 ...) covered by line 6 (any/any)
#   [ANY-ANY]   line 6: -A INPUT -j ACCEPT
#   [MGMT-EXPOSED] line 11: tcp/22 from 0.0.0.0/0
#   total rules 24, findings 5

import sys

# A realistic-looking lab export: two chains, one legacy migration rule,
# one duplicate, one shadowed rule. Edit freely; the parser does not care.
SAMPLE = """\
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A INPUT -s 10.20.0.0/16 -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.20.0.0/16 -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 0.0.0.0/0 -p tcp -m tcp --dport 3389 -j ACCEPT
-A INPUT -s 192.168.8.0/24 -p udp -m udp --dport 161 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A FORWARD -s 10.30.0.0/16 -d 10.20.0.0/16 -p tcp -m tcp --dport 3306 -j ACCEPT
-A FORWARD -j ACCEPT
COMMIT
"""

MGMT_PORTS = (22, 23, 3389, 5900, 8080)


def parse(text):
    # Return (lineno, chain, spec) for every -A line; keep raw spec for output.
    rules = []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("-A "):
            parts = s.split()
            chain = parts[1]
            rules.append((n, chain, " ".join(parts[2:]), s))
    return rules


def key_of(spec):
    # Drop the target (-j ...) and comments so "same match, different target"
    # still counts as a shadow candidate pair.
    toks = spec.split()
    out = []
    skip = False
    for t in toks:
        if skip:
            skip = False
            continue
        if t == "-j":
            skip = True
            continue
        out.append(t)
    return " ".join(out)


def get(spec, flag):
    # Pull the value after a flag like -s / -d / --dport, or None.
    toks = spec.split()
    for i, t in enumerate(toks):
        if t == flag and i + 1 < len(toks):
            return toks[i + 1]
    return None


def audit(rules):
    findings = []
    seen = {}
    for idx, (n, chain, spec, raw) in enumerate(rules):
        k = (chain, key_of(spec))
        if k in seen:
            findings.append("[DUPLICATE] line %d duplicates line %d" % (n, seen[k]))
        else:
            seen[k] = n
        if key_of(spec) == "" and get(spec, "-j"):
            findings.append("[ANY-ANY]   line %d: %s" % (n, raw))
        dport = get(spec, "--dport")
        src = get(spec, "-s")
        if dport and dport.isdigit() and int(dport) in MGMT_PORTS:
            if src in (None, "0.0.0.0/0", "::/0"):
                findings.append("[MGMT-EXPOSED] line %d: tcp/%s from %s"
                                    % (n, dport, src or "any"))
        # Shadow check: an earlier rule in the SAME chain whose match set is a
        # subset key of this one (approximation: identical chain, this rule's
        # key starts with the earlier rule's key or the earlier is any/any).
        for n2, chain2, spec2, raw2 in rules[:idx]:
            if chain2 != chain:
                continue
            k2 = key_of(spec2)
            if k2 == "":
                findings.append("[SHADOWED]  line %d (%s) covered by line %d (any/any)"
                                    % (n, raw, n2))
                break
            if k2 in k and k2 != k and get(spec2, "-j"):
                findings.append("[SHADOWED]  line %d (%s) covered by line %d (%s)"
                                    % (n, raw, n2, raw2))
                break
    return findings


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    text = open(path, encoding="ascii", errors="replace").read() if path else SAMPLE
    rules = parse(text)
    findings = audit(rules)
    print("== firewall-rules-audit report ==")
    for f in findings:
        print(f)
    print("total rules %d, findings %d" % (len(rules), len(findings)))
    # Exit 1 when structural findings exist so CI can gate on it.
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
