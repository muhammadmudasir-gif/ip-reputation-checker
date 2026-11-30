# IP Reputation Checker

Decide whether an IP address is worth trusting: private, loopback, CGNAT, documentation range, known scanner, or a clean public host. Works offline out of the box, and folds in live threat intel when you add an API key.

**Live demo:** https://muhammadmudasir-gif.github.io/ip-reputation-checker/
**CLI:** `python iprep.py 8.8.8.8`

## Two layers

**Offline (always on, no network, no key).** Classifies by real ranges, not guesses: RFC1918 and IPv6 ULA, loopback, link-local, multicast, unspecified, CGNAT, documentation/benchmarking/reserved ranges, plus a small bundled list of known scanners.

**Live (optional).** Set `ABUSEIPDB_API_KEY` and each public address is checked against AbuseIPDB, with results cached for 24 hours so repeat runs don't burn quota.

```bash
python iprep.py 8.8.8.8 45.155.205.233 192.168.1.10 --json
python iprep.py --file ips.txt --no-api
ABUSEIPDB_API_KEY=xxx python iprep.py 45.155.205.233
```

```
45.155.205.233   MALICIOUS      score  85  (offline)
    - known SSH brute-force scanner (public blocklists)
192.168.1.10     NOT-APPLICABLE score   0  (offline)
    - private (RFC1918/ULA) address: never routable on the internet
8.8.8.8          CLEAN          score   0  (offline)
```

Exit code is 1 when anything is judged malicious, so it can gate a pipeline.

## Why offline classification matters

An address that "looks like a threat" is usually just internal traffic. Reporting `192.168.1.10` as malicious is worse than useless: it trains you to ignore alerts. Private, loopback, link-local and multicast addresses are reported as **not-applicable** for internet reputation, and documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) are named as such rather than being lumped in with RFC1918.

## Failure handling

Rate limits, bad keys, timeouts and malformed responses are reported per address without killing the run, and offline findings are still shown. The cache tolerates corruption and unwritable paths: reputation data is a nice-to-have, never a single point of failure.

## Tests

```bash
python -m unittest discover -s tests    # 42 tests
```

Covered: every range boundary (`.0`/`.255` inclusive, neighbours excluded), IPv4 and IPv6, invalid inputs, verdict thresholds (0/10/25/74/75/100), whitelist capping, cache TTL and corrupt-cache recovery, atomic save, mocked API success, HTTP 429, HTTP 401, timeouts, invalid JSON, unexpected response shapes, sorting, duplicates, blank lines, and CLI exit codes.

The browser demo and the CLI share one classifier: a parity test requires identical scope, flags, reasons, verdicts and scores across all 58 golden addresses, including every boundary case.

## Honest limits

- Reputation is evidence, not proof. A clean address can still be a fresh attacker; a flagged one can be a shared NAT or a compromised innocent host.
- The bundled list is tiny and illustrative; the real value comes from a live feed.
- Verdicts should inform a decision (rate limit, challenge, monitor), never justify an automatic block on their own.
