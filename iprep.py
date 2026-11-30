#!/usr/bin/env python3
"""IP Reputation Checker.

Two layers, so it is useful even without an API key:

  1. OFFLINE classification (always runs, no network):
     private / loopback / link-local / multicast / reserved / CGNAT / bogon,
     plus a bundled list of documentation and known-bad test ranges.
  2. LIVE threat intel (optional): AbuseIPDB, only if ABUSEIPDB_API_KEY is set.
     Results are cached on disk with a TTL so repeat runs do not burn quota.

Usage:
    python iprep.py 8.8.8.8
    python iprep.py 8.8.8.8 192.168.1.1 203.0.113.9 --json
    python iprep.py --file ips.txt --no-api
    ABUSEIPDB_API_KEY=... python iprep.py 45.155.205.233
"""
import argparse
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_PATH = os.path.expanduser("~/.cache/iprep.json")
CACHE_TTL = 24 * 3600  # seconds

# Ranges worth naming explicitly in a report.
SPECIAL = [
    ("100.64.0.0/10", "CGNAT (carrier-grade NAT)", "carrier"),
    ("192.0.2.0/24", "documentation range (TEST-NET-1)", "reserved"),
    ("198.51.100.0/24", "documentation range (TEST-NET-2)", "reserved"),
    ("203.0.113.0/24", "documentation range (TEST-NET-3)", "reserved"),
    ("198.18.0.0/15", "benchmarking range", "reserved"),
    ("240.0.0.0/4", "reserved for future use", "reserved"),
    ("0.0.0.0/8", "'this network' — never a real peer", "bogon"),
    ("2001:db8::/32", "documentation range (IPv6)", "reserved"),
]
_SPECIAL_NETS = [(ipaddress.ip_network(c), label, kind) for c, label, kind in SPECIAL]

# A tiny bundled list so the tool has something to say offline.
# Real deployments feed this from a threat feed; these are well-known scanner
# and test addresses used in public blocklists and documentation.
BUNDLED_BAD = {
    "45.155.205.233": "known SSH brute-force scanner (public blocklists)",
    "185.220.101.1": "Tor exit node (public exit list)",
    "89.248.165.73": "known mass scanner (Shodan-class crawler)",
}


PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
LOOPBACK_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128")]
LINKLOCAL_NETS = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "fe80::/10")]


def _in(ip, nets):
    return any(ip.version == n.version and ip in n for n in nets)


def classify_offline(ip_str):
    """Return {version, scope, flags, reasons}. Never raises for valid IPs.

    Note: Python's ipaddress.is_private also covers documentation and benchmarking
    ranges, which are *not* RFC1918. We test explicit ranges so the label is honest.
    """
    ip = ipaddress.ip_address(ip_str)
    flags, reasons = [], []
    scope = "public"

    # 1. named special ranges first: they are more specific than "private"
    special_kind = None
    for net, label, kind in _SPECIAL_NETS:
        if ip.version == net.version and ip in net:
            flags.append(kind)
            reasons.append(label)
            special_kind = kind
            break

    # 2. structural ranges
    if _in(ip, LOOPBACK_NETS):
        scope = "loopback"; flags.append("loopback")
        reasons.append("loopback address: only meaningful on the local machine")
    elif _in(ip, LINKLOCAL_NETS):
        scope = "link-local"; flags.append("link-local")
        reasons.append("link-local address: same network segment only")
    elif ip.is_multicast:
        scope = "multicast"; flags.append("multicast")
        reasons.append("multicast address: not a single host")
    elif ip.is_unspecified:
        scope = "unspecified"; flags.append("unspecified")
        reasons.append("unspecified address (0.0.0.0 / ::)")
    elif _in(ip, PRIVATE_NETS):
        scope = "private"; flags.append("private")
        reasons.append("private (RFC1918/ULA) address: never routable on the internet")
    elif special_kind == "carrier":
        scope = "carrier"
    elif special_kind == "reserved" or special_kind == "bogon" or ip.is_reserved:
        scope = "reserved"

    if ip_str in BUNDLED_BAD:
        flags.append("known-bad")
        reasons.append(BUNDLED_BAD[ip_str])
    return {"version": ip.version, "scope": scope, "flags": sorted(set(flags)), "reasons": reasons}


def verdict_from(offline, api=None):
    """Combine offline flags with (optional) API data into one verdict."""
    score = 0
    reasons = list(offline["reasons"])
    if api:
        conf = int(api.get("abuseConfidenceScore", 0) or 0)
        score = conf
        if conf:
            reasons.append(f"AbuseIPDB confidence {conf}% over {api.get('totalReports', 0)} report(s)")
        if api.get("usageType"):
            reasons.append(f"usage type: {api['usageType']}")
        if api.get("countryCode"):
            reasons.append(f"country: {api['countryCode']}")
        if api.get("isWhitelisted"):
            reasons.append("whitelisted by AbuseIPDB")
            score = min(score, 10)
    if "known-bad" in offline["flags"]:
        score = max(score, 85)
    if offline["scope"] in ("private", "loopback", "link-local", "multicast"):
        score = 0  # internal addresses are not internet reputation questions
    if score >= 75:
        v = "malicious"
    elif score >= 25:
        v = "suspicious"
    elif score > 0:
        v = "low-risk"
    elif offline["scope"] == "public":
        v = "clean"
    else:
        v = "not-applicable"
    return {"score": score, "verdict": v, "reasons": reasons}


def load_cache(path=CACHE_PATH):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}  # a corrupt cache must never break a lookup


def save_cache(cache, path=CACHE_PATH):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f)
        os.replace(tmp, path)
    except OSError:
        pass  # caching is best-effort, never fatal


def cache_get(cache, ip, now=None):
    now = time.time() if now is None else now
    entry = cache.get(ip)
    if not entry or not isinstance(entry, dict):
        return None
    if now - entry.get("ts", 0) > CACHE_TTL:
        return None
    return entry.get("data")


def cache_put(cache, ip, data, now=None):
    cache[ip] = {"ts": time.time() if now is None else now, "data": data}
    return cache


def query_api(ip, key, timeout=8, opener=None):
    """One AbuseIPDB lookup. Raises RuntimeError with a readable message on failure."""
    params = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(f"{API_URL}?{params}", headers={"Key": key, "Accept": "application/json"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
            payload = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RuntimeError("rate limit reached (HTTP 429) — cached results are still shown")
        if e.code == 401:
            raise RuntimeError("API key rejected (HTTP 401) — check ABUSEIPDB_API_KEY")
        raise RuntimeError(f"API error HTTP {e.code}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"network error: {e.reason}")
    except TimeoutError:
        raise RuntimeError("API request timed out")
    except json.JSONDecodeError:
        raise RuntimeError("API returned invalid JSON")
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise RuntimeError("unexpected API response shape")
    return data


def check(ips, key=None, use_api=True, cache=None, now=None, opener=None):
    cache = load_cache() if cache is None else cache
    results, errors = [], []
    for raw in ips:
        ip_str = str(raw).strip()
        if not ip_str:
            continue
        try:
            offline = classify_offline(ip_str)
        except ValueError:
            errors.append({"input": ip_str, "error": "not a valid IPv4 or IPv6 address"})
            continue
        api, source = None, "offline"
        if use_api and key:
            cached = cache_get(cache, ip_str, now)
            if cached is not None:
                api, source = cached, "cache"
            else:
                try:
                    api = query_api(ip_str, key, opener=opener)
                    cache_put(cache, ip_str, api, now)
                    source = "api"
                except RuntimeError as e:
                    errors.append({"input": ip_str, "error": str(e)})
        results.append({"ip": ip_str, "offline": offline, "api": api, "source": source, **verdict_from(offline, api)})
    results.sort(key=lambda r: (-r["score"], r["ip"]))
    if use_api and key:
        save_cache(cache)
    return {"results": results, "errors": errors}


def render(report):
    lines = []
    for r in report["results"]:
        lines.append(f"{r['ip']:24} {r['verdict'].upper():14} score {r['score']:3}  ({r['source']})")
        for reason in r["reasons"]:
            lines.append(f"    - {reason}")
    for e in report["errors"]:
        lines.append(f"{e['input']:24} ERROR: {e['error']}")
    if not report["results"] and not report["errors"]:
        lines.append("Nothing to check.")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="IP reputation checker")
    ap.add_argument("ips", nargs="*")
    ap.add_argument("--file", help="file with one IP per line")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-api", action="store_true", help="offline checks only")
    ap.add_argument("--cache", default=CACHE_PATH)
    args = ap.parse_args(argv)

    ips = list(args.ips)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as f:
                ips += [l.split("#")[0].strip() for l in f if l.split("#")[0].strip()]
        except FileNotFoundError:
            print(f"error: file not found: {args.file}", file=sys.stderr)
            return 2
    if not ips:
        ap.error("give at least one IP or --file")
    key = None if args.no_api else os.environ.get("ABUSEIPDB_API_KEY")
    report = check(ips, key=key, use_api=bool(key) and not args.no_api, cache=load_cache(args.cache))
    if key:
        save_cache(load_cache(args.cache), args.cache)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report))
    return 1 if any(r["verdict"] == "malicious" for r in report["results"]) else 0


if __name__ == "__main__":
    sys.exit(main())
