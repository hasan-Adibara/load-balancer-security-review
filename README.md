# Load Balancer Security Review: a policy engine every request obeys, holding every key

Both teams assume the other owns it. That is the standing joke about load balancers and application delivery controllers, and it has real consequences: the ADC sits at the exact point where network engineering and application security overlap, and neither side reviews it carefully. My position is blunt -- the ADC is the most powerful single device in most environments. It terminates TLS, rewrites requests, decides which backend serves which user, and often fronts the authentication path, and it is reviewed less carefully than either a web server or a firewall. A load balancer misconfiguration is not one host's problem; it is an inheritance rule for every application behind it.

## SSL offload redistributes trust, it does not remove it

The moment TLS terminates at the load balancer, the security conversation moves. Plaintext now flows from ADC to backend, so the question becomes: what protects that leg? On real engagements I find backend pools over plain HTTP across routed segments, or with TLS but certificate validation disabled "to make it work" -- which means any host that can route to the backend pool can impersonate it, and the line of trust quietly moved from the perimeter to wherever routing allows. The deeper consequence: the ADC now holds the private keys for every domain it fronts, so the key management posture of the ADC (how keys are imported, whether they are exportable via its API or backup files, who has admin access to the box) is effectively the key management posture of the entire estate. Losing the load balancer's admin plane is losing every TLS identity it holds at once. On F5 BIG-IP, the history here is severe -- CVE-2020-5902 in the Traffic Management User Interface gave unauthenticated RCE and was mass-exploited within days, and it happened precisely because the management plane was treated as a convenience rather than as Tier-0. The verification is byte-level and cheap:

```bash
# what actually reaches the backend: raw-echo listener behind the virtual server
nc -l -p 8080 > raw-request.txt
curl -s https://app.targetcorp.example/ -H 'X-Forwarded-For: 1.2.3.4' -H 'Host: app.targetcorp.example'
cat raw-request.txt   # diff vs what the edge received -- the delta is the undocumented API
```

## Header handling is where application logic leaks in

Load balancers do not just forward traffic; they edit it, and every edit is an opportunity for a parser differential. X-Forwarded-For: does the ADC append the client IP or trust what arrives, and do backend applications read the first or last value in the list? An application using XFF for rate limiting or authorization can be defeated by a client-supplied header if the ADC does not strip it on entry. Host header: does the balancer preserve, overwrite, or append, and does any backend use it to build absolute URLs or password-reset links? The class of bugs that request smuggling exploits lives exactly here -- front-end and back-end disagreeing about header normalization, duplicate headers, or Content-Length versus Transfer-Encoding -- and an ADC is a front-end by definition. My review compares, byte for byte, what the ADC forwards versus what arrived, and the delta between them is the real application-facing API surface, which is almost never documented. The header-behavior matrix I fill in for every virtual server:

| Header | Edge behavior to verify | Backend assumption that breaks | Attack outcome |
|---|---|---|---|
| X-Forwarded-For | strip or overwrite on entry? | app trusts first value | authz/rate-limit bypass |
| Host | preserved, overwritten, whitelist? | app builds absolute URLs | reset-link poisoning, cache keys |
| X-Original-URL / X-Rewrite-URL | stripped at edge? | backend honors for routing | ACL bypass |
| Transfer-Encoding / CL | canonicalized, duplicates rejected? | backend picks its own | smuggling pair |
| Connection / hop-by-hop | stripped per RFC 7230 6.1? | backend honors arbitrary | smuggling, header injection |
| X-Forwarded-Proto | forced to https? | app generates http links | mixed content, redirect logic |

Read that table again with fresh eyes: every row is a decision someone made in an ADC GUI years ago, and none of the rows appear in any application-level security review -- the ADC's rewrite layer is production authorization logic that lives outside the code review process.

## The management plane is the actual attack surface

Every serious ADC incident I have worked traces to management plane exposure, not service plane weakness. The service plane faces the internet and is patched and monitored; the management interface faces a "management network" that, on inspection, often spans sites, includes old VPN pools, or is reachable from DMZ segments. F5's CVE-2022-1388 (iControl REST auth bypass), the long run of APM and iRule-related CVEs, and nginx misconfigurations that expose `stub_status` or an open proxy port all share a pattern: powerful interfaces that nobody remembered were listening. The review enumerates every listening port on every ADC interface and asks three questions per port: what is it, who can reach it, and who decided that. A listening management service reachable from more than one trust zone is a finding even if no CVE applies, because the exposure outlives any patch cycle:

```bash
nmap -sT -Pn -p 22,443,8443,4353 --open <adc-self-ips>   # 4353 = iControl, treat as Tier-0
```

The management-plane finding needs no CVE to be real: reachability from a second trust zone is the vulnerability, and every patch cycle that follows is remediation theater until the reachability itself is removed. Whoever reaches the management plane inherits the estate's TLS keys, its backend pool topology, and its routing logic in one read -- a single console that should be priced as a crown jewel.

## Health checks, persistence, and routing logic as attack primitives

The most underexamined surface is the ADC's decision logic. Health checks that authenticate to backends store credentials in the config, and config backups are frequently world-readable on a share. Persistence (sticky sessions) keyed on client-supplied values -- a cookie, an SSL session ID, a source IP from an XFF header -- can be steered by an attacker to concentrate on a specific backend, defeating load-based protections or targeting the one backend with a known-weak build. Content-switching rules that route on URI patterns create shadow paths: `/admin/*` routed to an internal pool that skips the WAF, a legacy path routed to an old application nobody inventories. iRules on F5 are the extreme case -- arbitrary TCL executing per-request, often written years ago by someone who has left -- and I review them as code, looking for string concatenation into redirects, header injection, and responses that reflect request data. The ADC is an application server for routing decisions, and routing decisions are authorization decisions; they deserve the same code review as authentication middleware.

## What a review actually produces

What I aim for is not a vulnerability list but a trust map: for each virtual server, which TLS identity terminates it, what headers survive the trip, which backend pool and which network path serve it, which management interfaces touch its configuration, and where the authentication boundary sits relative to the ADC. Findings fall out of that map naturally -- a virtual server that skips the WAF, a backend with validation disabled, an iRule that rewrites auth headers, a config backup with keys on a file share. Remediation priority also falls out naturally, because the map shows which fix removes exposure for twenty applications and which fixes one. On the defender side, the telemetry that exists: ADC request logs (F5's HTTP logging profiles, nginx access logs) are the most complete request record in the estate and usually ship to nothing -- routing them to the SIEM gives the SOC per-virtual-server baselines that catch both smuggling-class anomalies and shadow-path probing; management-plane access logs (iControl REST, TMUI access) should alert on first-time source IPs and on configuration-change API calls; and config drift monitoring on the ADC itself, because the persistent-access move after ADC compromise is usually a new virtual server or iRule, and that is a diff someone should be reading.

One finding that repeats, and it is the one clients remember: on two estates, the object that mattered was a virtual server nobody owned -- a test application promoted to production years earlier, terminating TLS for a certificate the certificate team had expired and re-issued without knowing who used it, routed to a backend pool the server team had decommissioned and re-IPed without telling anyone. It still served traffic from an old snapshot of the application, over a protocol version the ADC was otherwise configured to refuse. An ADC accumulates decisions the way an estate accumulates DNS records, and unlike DNS, its decisions silently define who can reach what.

A load balancer is not plumbing -- it is a policy engine that every request obeys, holding keys for the whole estate. Whoever administers the ADC administers the boundaries of trust, whether the security team has noticed or not.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
