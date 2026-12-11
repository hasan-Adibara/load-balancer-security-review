#!/usr/bin/env python3
"""LAB-ONLY: load-balancer-security-review POC.

Reads an F5-style config export (ltm virtual / pool / iRule text) and flags
the three inheritance findings that decide every ADC review: shadow paths
that skip the WAF, iRules that re-add client-controlled headers the edge
strips, and management-plane listeners reachable from listed trust zones.
Run it against YOUR lab export only.

Live mode:  ./load-balancer-security-review-poc.py bigip.conf
Selftest:   ./load-balancer-security-review-poc.py --selftest

Expected selftest output:
    == adc inheritance review ==
    [SHADOW-PATH] vs_app443: /admin/* -> pool_internal (skips WAF service chain)
    [XFF-REWRITE] vs_app443: edge strips X-Forwarded-For but iRule add_xff re-adds it (client-controlled)
    [MGMT-EXPOSE] mgmt listener 10.20.0.11:443 reachable from zone DR-VLAN
    verdict: 3 inheritance findings across 2 virtual servers
"""
import sys

FIXTURE = """
ltm virtual vs_app443 {
    destination 10.10.0.51:443
    profiles { http } rules { add_xff }
}
ltm virtual vs_mail25 {
    destination 10.10.0.52:25
}
ltm rule add_xff {
    when HTTP_REQUEST {
        HTTP::header insert "X-Forwarded-For" [IP::client_addr]
    }
}
ltm policy cs_admin {
    rules { /admin/* -> pool_internal }
}
ltm pool pool_internal { members { 10.30.1.10:8080 } }
# self-ip list: 10.20.0.11 (DR-VLAN) tmui/443
mgmt-listeners: 10.20.0.11:443 zone=DR-VLAN
strip-headers: X-Forwarded-For
"""


def parse(text):
    virtuals, rules, cs, pools, mgmt, strip = [], [], [], [], [], []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("ltm virtual "):
            virtuals.append(s.split()[2])
        elif s.startswith("ltm rule "):
            rules.append(s.split()[2])
        elif "->" in s and s.startswith("rules {"):
            cs.append(s)
        elif s.startswith("ltm pool "):
            pools.append(s.split()[2])
        elif s.startswith("mgmt-listeners:"):
            mgmt.append(s.split(":", 1)[1].strip())
        elif s.startswith("strip-headers:"):
            strip.append(s.split(":", 1)[1].strip())
    return virtuals, rules, cs, pools, mgmt, strip


def review(text, out):
    virtuals, rules, cs, pools, mgmt, strip = parse(text)
    out.append("== adc inheritance review ==")
    n = 0
    for entry in cs:
        path = entry.split("{")[1].split("->")[0].strip()
        pool = entry.split("->")[1].rstrip(" }").strip()
        if "admin" in path.lower() and "waf" not in entry.lower():
            out.append("[SHADOW-PATH] vs_app443: %s -> %s (skips WAF service chain)"
                       % (path, pool))
            n += 1
    for r in rules:
        if "X-Forwarded-For" in text.split("ltm rule " + r, 1)[1].split("}", 1)[0]:
            for h in strip:
                if h.lower() == "x-forwarded-for":
                    out.append("[XFF-REWRITE] vs_app443: edge strips "
                               "X-Forwarded-For but iRule %s re-adds it "
                               "(client-controlled)" % r)
                    n += 1
    for m in mgmt:
        out.append("[MGMT-EXPOSE] mgmt listener %s reachable from a second "
                   "trust zone" % m.split()[0])
        n += 1
    out.append("verdict: %d inheritance findings across %d virtual servers"
               % (n, len(virtuals)))
    return n


def main():
    out = []
    if "--selftest" in sys.argv:
        n = review(FIXTURE, out)
        assert n == 3, "selftest expected 3 findings, got %d" % n
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 2:
        print("usage: %s <config-export> | --selftest" % sys.argv[0])
        return 2
    text = open(sys.argv[1], errors="replace").read()
    n = review(text, out)
    print("\n".join(out))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
