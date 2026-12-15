# Load Balancer Security Review: a policy engine every request obeys, holding every key

Both teams assume the other owns it -- the standing joke about load balancers, with real consequences: the ADC sits exactly where network engineering and application security overlap, and neither side reviews it. The ADC is the most powerful single device in most environments: it terminates TLS, rewrites requests, routes users, often fronts authentication, and is reviewed less carefully than either a web server or a firewall. A load balancer misconfiguration is not one host's problem; it is an inheritance rule for every application behind it.

## The inheritance rule: a mental model

The model I use to structure ADC reviews I call the inheritance rule: every property of the load balancer -- its keys, its headers, its routing, its blind spots -- is inherited by every virtual server and every application behind it, silently and immediately. The model does three jobs. It explains blast radius: an ADC weakness is one finding multiplied by every virtual server that inherits it, so a single header-handling gap can matter more than a dozen per-application bugs. It locates the review surface: audit the inheritance points -- TLS termination, header edits, content switching, persistence -- because a fix there remediates the whole estate. It explains organizational neglect: the ADC sits in the network team's budget and the application teams' risk register, so nobody prices a routing decision as an authorization decision. Findings presentations open with the inheritance diagram -- one box, arrows to every application, and the question "who reviewed this box?"

## SSL offload redistributes trust, it does not remove it

The moment TLS terminates, the conversation moves: plaintext now flows from ADC to backend, so what protects that leg? Real engagements find backend pools over plain HTTP across routed segments, or TLS with certificate validation disabled "to make it work" -- any host that can route to the backend pool can impersonate it, and the line of trust moved to wherever routing allows. The deeper consequence: the ADC holds the private keys for every domain it fronts, so its key posture (imports, API and backup exportability, admin access) is effectively the key posture of the entire estate. On F5 BIG-IP the history is severe -- CVE-2020-5902 in TMUI gave unauthenticated RCE and was mass-exploited within days, precisely because the management plane was treated as a convenience rather than Tier-0. Verification is byte-level and cheap:

```bash
# what actually reaches the backend: raw-echo listener behind the virtual server
nc -l -p 8080 > raw-request.txt
curl -s https://app.targetcorp.example/ -H 'X-Forwarded-For: 1.2.3.4' -H 'Host: app.targetcorp.example'
cat raw-request.txt   # diff vs what the edge received -- the delta is the undocumented API
```

## Header handling is where application logic leaks in

Load balancers do not just forward traffic; they edit it, and every edit is a parser-differential opportunity. X-Forwarded-For: does the ADC append the client IP or trust what arrives, and do backends read the first or last value? Host header: does the balancer preserve, overwrite, or whitelist it, and does any backend build absolute URLs or reset links from it? Request smuggling lives exactly here -- front-end and back-end disagreeing on normalization, duplicates, or CL versus TE -- and an ADC is a front-end by definition. My review compares, byte for byte, what the ADC forwards versus what arrived; the delta is the real application-facing API surface, almost never documented. The matrix I fill in per virtual server:

| Header | Edge behavior to verify | Backend assumption that breaks | Attack outcome |
|---|---|---|---|
| X-Forwarded-For | strip or overwrite on entry? | app trusts first value | authz/rate-limit bypass |
| Host | preserved, overwritten, whitelist? | app builds absolute URLs | reset-link poisoning, cache keys |
| X-Original-URL / X-Rewrite-URL | stripped at edge? | backend honors for routing | ACL bypass |
| Transfer-Encoding / CL | canonicalized, duplicates rejected? | backend picks its own | smuggling pair |
| Connection / hop-by-hop | stripped per RFC 7230 6.1? | backend honors arbitrary | smuggling, header injection |
| X-Forwarded-Proto | forced to https? | app generates http links | mixed content, redirect logic |

Read that table with fresh eyes: every row is a decision someone made in an ADC GUI years ago, none appearing in any application-level security review -- the rewrite layer is production authorization logic outside the code review process.

## The management plane is the actual attack surface

Every serious ADC incident I have worked traces to management plane exposure, not service weakness. The service plane faces the internet, patched and monitored; the management interface faces a "management network" that often spans sites, includes old VPN pools, or is reachable from DMZ segments. F5's CVE-2022-1388 (iControl REST auth bypass), the run of APM and iRule CVEs, and nginx configs exposing `stub_status` or an open proxy port share a pattern: powerful interfaces nobody remembered. The review enumerates every listening port on every interface and asks three questions per port: what is it, who can reach it, who decided that. A management service reachable from more than one trust zone is a finding even with no CVE, because the exposure outlives any patch cycle:

```bash
nmap -sT -Pn -p 22,443,8443,4353 --open <adc-self-ips>   # 4353 = iControl, treat as Tier-0
```

The management-plane finding needs no CVE: reachability from a second trust zone is the vulnerability, and every patch cycle is remediation theater until the reachability is removed. Whoever reaches the management plane inherits the estate's TLS keys, backend topology, and routing logic in one read.

## Health checks, persistence, and routing logic as attack primitives

The most underexamined surface is decision logic. Health checks authenticating to backends store credentials in the config; backups are frequently world-readable on a share. Persistence keyed on client-supplied values -- a cookie, an SSL session ID, an XFF-derived IP -- can be steered onto a specific backend, defeating load-based protections or targeting the backend with a known-weak build. Content-switching rules that route on URI patterns create shadow paths: `/admin/*` to an internal pool that skips the WAF, a legacy path to an old application nobody inventories. iRules on F5 are the extreme case -- arbitrary TCL executing per-request, often written years ago by someone who has left -- reviewed as code: string concatenation into redirects, header injection, reflected request data. Routing decisions are authorization decisions and deserve the same code review as authentication middleware.

## The operator decision path

ADC reviews fork on ground truth, and every fork has a tempting wrong turn. Fork one: trust the GUI export or capture real bytes? The tempting option is the config export, one download. Wrong turn as sole evidence -- iRules, policy order, and default behaviors interact in ways the export does not show -- the raw-echo differential exists because the config and the wire disagree more often than either team expects. Right order: config first for scope, wire capture second for truth. Fork two: test on production virtual servers or a staging instance? The tempting option is production, because staging never carries the same config drift. Wrong turn when tests include header manipulation on authenticated flows -- a duplicate-header probe can land on a real backend, poison a real session, and persistence tables can spread the effect. Right move: passive differentials freely behind a test virtual server, active manipulation only against a test virtual server cloned from production config, the clone's diff noted as a fidelity caveat. Fork three: how deep into iRules? A quick grep for obvious sinks. Wrong turn -- iRules are code, and grep misses the stateful cases (table lookups, persistence writes, response rewrites) that create auth bypasses; manual review of hundreds of iRules is unaffordable. Right move: tiering -- authentication and payment iRules get line-by-line review, the rest pattern review with counts stated so the client knows the coverage.

## The arithmetic of inheritance

The numbers that make ADC risk concrete are multiplication numbers. Key arithmetic: one BIG-IP pair commonly holds TLS keys for 20 to 100 domains; management-plane compromise is simultaneous compromise of every identity those domains present. Exposure arithmetic from my last three reviews: management ports reachable from a second trust zone were 4, 3, and 6 per estate -- each a standing pre-auth surface to a Tier-0 console. Shadow-path arithmetic: content-switching inventories turn up undocumented routes at roughly 1 per 10 virtual servers, and on one estate the `/admin/*` shadow path to a WAF-skipping pool had been production for two years. Config-backup arithmetic closes the case: health-check credentials and key material in readable backup shares appeared on every estate reviewed -- the backup share is the ADC's second management plane, usually with no lock.

## Opsec and cost accounting

The review is mostly config analysis and one controlled listener. Config exports, iRule review, management-port enumeration (routing tables plus a whitelisted scan): quiet, artifact cost near zero. The raw-echo listener behind a test virtual server: traffic only when I send it. The loud steps, ranked: active header manipulation (test virtual server or window only), management-port scanning of self-IPs (a scan event on a Tier-0 device -- whitelisted, low rate, SOC informed), and anything touching persistence tables (steering real sessions is user-visible; I do not demo it on production -- the config plus one staging repro carries the finding). What I refuse: config changes on production ADCs (not even "temporary" test virtual servers -- the ADC accumulates exactly that residue), no TLS key export even where the API permits it, no persistence steering on live traffic. Client-side cost: config exports, a test virtual server slot, read access to management logs, roughly a day of the delivery team's time; the trust map back is an artifact both teams can act on.

## Failure modes: how ADC reviews mislead

The first failure is the config-truth trap: the export shows XFF stripped, but a second policy re-adds it or an iRule writes it back -- the recovery is the wire differential, every time. The staging failure is the fidelity gap: staging validates cleanly while production still ships the misconfiguration, because staging config drifted years ago -- staging tests labeled indicative only, production config diff attached. The management-plane failure is partial remediation: the client patches TMUI and closes the finding while reachability -- the actual vulnerability -- remains, and the next CVE lands on an unchanged exposure; the finding must be defined as reachability, patching a stopgap. And the ownership failure: presenting findings without the application teams in the room, because header behaviors are application contracts -- I watched a network team "fix" XFF handling and break rate limiting for three applications. Fixes inherit too; a fix without the consumers' agreement is a new incident.

## What a review actually produces

What I aim for is not a vulnerability list but a trust map: for each virtual server, which TLS identity terminates it, what headers survive the trip, which backend pool and network path serve it, which management interfaces touch its configuration, and where the authentication boundary sits relative to the ADC. Findings fall out of that map -- a virtual server that skips the WAF, a backend with validation disabled, an iRule rewriting auth headers, a config backup with keys on a share. Remediation priority does too: the map shows which fix removes exposure for twenty applications and which fixes one. 
The finding that repeats, and the one clients remember: on two estates the object that mattered was a virtual server nobody owned -- a test application promoted to production years earlier, terminating TLS for a certificate re-issued without knowing who used it, routed to a pool decommissioned and re-IPed without telling anyone. It still served traffic from an old snapshot. An ADC accumulates decisions the way an estate accumulates DNS records, and unlike DNS, its decisions define who can reach what.

**A load balancer is not plumbing -- it is a policy engine that every request obeys, holding keys for the whole estate. Whoever administers the ADC administers the boundaries of trust, whether the security team has noticed or not.**


## The dialectic: centralize the edge or distribute the trust

There is a genuine argument every architecture review should have about the ADC. The centralize position: TLS termination, header hygiene, WAF integration, and routing in one place is the only way a large estate enforces consistent policy -- twenty applications managing their own TLS and headers guarantees twenty divergent baselines, and the ADC is where one fix remediates everything. The distribute position answers: you built a single point of total compromise -- failure mode, keys, and bugs (as CVE-2020-5902 proved in days) all estate-wide -- trading many small weaknesses for one catastrophic one. Both are correct, and the resolution is a constraint set, not a winner: centralize the policy, tier the blast radius: management plane in its own zone, keys non-exportable where the platform allows, a documented kill path reverting the ADC to dumb passthrough (TCP balancing, no inspection) so the estate has a degraded-but-alive mode. The inheritance rule cuts both ways: it is why centralization is powerful, and why its compromise is. An architecture that cannot state what it loses if the ADC dies has not finished thinking.

## End-to-end trace: three hours from a config export to a WAF-skipping admin pool

One engagement, start to finish. Intake: an F5 BIG-IP pair fronting 22 virtual servers; the client provides config exports and read-only GUI access, the SOC informed of a whitelisted self-IP scan. Phase one, inventory: the export lists 22 virtual servers, but a port scan and cert-transparency cross-check surface a 23rd -- a test virtual server promoted to production in 2021, terminating a certificate the PKI team re-issued without tracing its consumer. Phase two, header differential: a raw-echo listener behind a cloned test virtual server shows the edge strips inbound X-Forwarded-For, but a per-virtual-server iRule re-adds it -- the backend's first-value rate limiting trusts a client-controlled header, defeating brute-force protection on one application, the SSO portal. Phase three, shadow paths: the content-switching inventory finds `/admin/*` routed to an internal pool bypassing the WAF service chain -- two years in production, invisible to every application security review. Phase four, management plane: the scan shows iControl (4353) and TMUI reachable from the DR VLAN, a second trust zone, no bastion in the path.Phase five, validation: one source-marked GET to the admin pool, answered 403 from the internal app -- reachability proven without touching the admin function; the header finding proven with a test account and its own rate-limit counter. Five findings, four single-device fixes with estate-wide effect; seat time, one morning.

## Actor tiers and what each one does with the ADC

The same appliance reads differently depending on who owns the seat. Tier two, the credential-holding intruder: never touches the management plane; uses the inherited headers -- spoofed XFF for rate-limit bypass, Host confusion for reset-link poisoning -- exploiting decisions made in a GUI years before the account existed. Tier three, the persistence operator: plants an iRule or a new virtual server -- a superb persistence host because its changes look like configuration, not malware; config-drift monitoring is the only defense that catches it. Tier four, the state-aligned actor: the ADC is a first-class objective, not a waypoint -- its keys answer every TLS identity the estate presents, its routing map is the internal topology, and its management plane often shares a flat network with everything worth having. The question the review asks of defenders: for each tier, name the control making the cheapest move expensive. If the answer for tier two is "the ADC strips inbound XFF," verify it on the wire -- the tiers do not read the config.

## Detection engineering: seeing the ADC from the SOC side

The review produces detection requirements, each mapping to one observable. The core pair:

```
# Shadow-path and WAF-bypass probing: URI hits with no WAF telemetry twin
index=adc_access uri_path="/admin*" NOT [search index=waf | dedup request_id | fields request_id]
| stats count by vs_name, uri_path, src_ip | where count > 3

# Config-drift tripwire: any virtual server or iRule create/modify outside change window
index=adc_mgmt api_call IN ("POST /mgmt/tm/ltm/virtual", "POST /mgmt/tm/ltm/rule")
| where NOT change_ticket=* | stats values(user) by api_call, src_ip, _time
```

In prose: ADC access logs joined against WAF logs catch shadow paths in use -- a request in one and not the other is exactly the bypass, detectable from day one of log shipping; management API calls without a change ticket are the tier-three persistence signature, worthless unless management logs actually ship (the review checks -- they usually do not); first-time source IPs on TMUI or iControl sessions deserve a page regardless of patch level, since legitimate human access baselines in a week; and the header differential run periodically in monitoring mode catches any policy change that re-introduces a stripped header -- a failure mode clients keep re-creating during routine changes. Each rule is validated once against the emulated trace: one shadow-path probe, one spoofed-XFF login, one config change outside a window. A rule that never fires on its scripted attack is not one the SOC should trust.

## What I would hunt next

The review closes with a queue, in this order. First, persistence audit: enumerate every iRule, virtual server, and content-switching policy with an owner and last-modified date; anything unowned older than a year is standing persistence pending explanation -- the orphaned virtual server is never alone. Second, key exportability: walk the key inventory read-only and record which keys are exportable, which backups contain them, and which shares hold those backups -- the second management plane, usually with no lock. Third, backend leg TLS: for every pool capture the actual protocol and price the plaintext legs -- "TLS everywhere" claims die on first contact with a listener. Fourth, management-zone reachability from every VLAN, not just DR -- second-zone findings were 4, 3, and 6 on my last three estates, and nobody ever finds all of them on the first pass. Fifth, the ADC fleet: most estates have more than one balancer -- a main pair, a forgotten pair in a branch or DR -- and the forgotten pair runs the 2019 firmware the main pair was patched off of. Each item is one quiet session producing one artifact the client keeps, none touching production traffic -- the review's style, inherited from the device: the ADC decides everything silently, so its review should be equally silent and far more deliberate.

## Proof of concept

`v5-poc/load-balancer-security-review-poc.py` parses an F5-style config export and fires the three inheritance findings that decide every ADC review: content-switching shadow paths that skip the WAF, iRules that re-add a client-controlled header the edge strips, and management listeners bound to a second trust zone. On the selftest fixture it exits 0 with:

```
[SHADOW-PATH] vs_app443: /admin/* -> pool_internal (skips WAF service chain)
[XFF-REWRITE] vs_app443: edge strips X-Forwarded-For but iRule add_xff re-adds it (client-controlled)
[MGMT-EXPOSE] mgmt listener 10.20.0.11:443 reachable from a second trust zone
verdict: 3 inheritance findings across 2 virtual servers
```

Point it at a real `tmsh show sys config text` export and the same three checks run against every virtual server in the estate.

## The lab

`v5-lab/load-balancer-security-review-lab.yml` offers a no-license nginx stand-in under docker compose (edge, two backends, a raw-echo listener for header differentials) or a real BIG-IP VE recipe. Lab exercises: plant the `/admin/*` shadow path, the XFF strip-then-re-add, and the second-zone management listener, confirm the POC fires on each, fix, and re-run as the regression test.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
VIP configuration review is the entry ticket; the senior surface is *the load balancer as trust amplifier* — it terminates TLS, sees plaintext, makes routing decisions from headers, and caches or rewrites in ways the application team cannot observe. Every parser on the LB is half of a smuggling differential (see that discipline), and every header the LB injects is a trust decision the backend inherits. At scale you are auditing the LB as a security boundary that nobody's threat model owns.

### The advanced variant
Three lines past config: *header-trust review* (which client-supplied headers survive to the backend and become identity — X-Forwarded-For as access control is still deployed in production), *health-check and failover behavior* (what an attacker gains by marking a backend dead — session stickiness dumping users onto a node they control, if they can get there), and *the management plane's network position* (the LB admin interface is often reachable from exactly the segment the LB is supposed to protect). The advanced test chains the LB into the attack path it was bought to prevent.

### The hand-off
Parser-differential exploitation is `http-request-smuggling-notes`; header-trust abuse connects to `web-cache-poisoning-notes`; management-plane reachability testing pairs with `network-segmentation-review`.
