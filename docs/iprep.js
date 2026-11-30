// Browser port of iprep.py — offline classification + verdict logic (no network).
(function (root) {
  "use strict";

  function parseIP(text) {
    const s = String(text).trim();
    if (!s) throw new Error("empty");
    if (s.includes(":")) {
      const parts = s.split("::");
      if (parts.length > 2) throw new Error("bad ipv6");
      const head = parts[0] ? parts[0].split(":") : [];
      const tail = parts.length === 2 && parts[1] !== "" ? parts[1].split(":") : [];
      const fill = parts.length === 2 ? 8 - head.length - tail.length : 0;
      if (parts.length === 2 && fill < 0) throw new Error("bad ipv6");
      const groups = [...head, ...Array(fill).fill("0"), ...tail];
      if (groups.length !== 8) throw new Error("bad ipv6");
      let v = 0n;
      for (const g of groups) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new Error("bad ipv6");
        v = (v << 16n) + BigInt(parseInt(g, 16));
      }
      return { value: v, bits: 128 };
    }
    const p = s.split(".");
    if (p.length !== 4) throw new Error("bad ipv4");
    let v = 0n;
    for (const oct of p) {
      if (!/^\d{1,3}$/.test(oct)) throw new Error("bad ipv4");
      const n = Number(oct);
      if (n > 255) throw new Error("bad ipv4");
      v = (v << 8n) + BigInt(n);
    }
    return { value: v, bits: 32 };
  }

  function net(cidr) {
    const [addr, pre] = cidr.split("/");
    const ip = parseIP(addr);
    const prefix = Number(pre);
    const mask = ((1n << BigInt(ip.bits)) - 1n) ^ ((1n << BigInt(ip.bits - prefix)) - 1n);
    return { value: ip.value & mask, bits: ip.bits, prefix };
  }

  const N = {};
  ["100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15",
    "240.0.0.0/4", "0.0.0.0/8", "2001:db8::/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "fc00::/7", "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8"]
    .forEach(c => { N[c] = net(c); });

  const SPECIAL = [
    ["100.64.0.0/10", "CGNAT (carrier-grade NAT)", "carrier"],
    ["192.0.2.0/24", "documentation range (TEST-NET-1)", "reserved"],
    ["198.51.100.0/24", "documentation range (TEST-NET-2)", "reserved"],
    ["203.0.113.0/24", "documentation range (TEST-NET-3)", "reserved"],
    ["198.18.0.0/15", "benchmarking range", "reserved"],
    ["240.0.0.0/4", "reserved for future use", "reserved"],
    ["0.0.0.0/8", "'this network' — never a real peer", "bogon"],
    ["2001:db8::/32", "documentation range (IPv6)", "reserved"],
  ];
  const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
  const LOOPBACK = ["127.0.0.0/8", "::1/128"];
  const LINKLOCAL = ["169.254.0.0/16", "fe80::/10"];
  const MULTICAST = ["224.0.0.0/4", "ff00::/8"];

  const BUNDLED_BAD = {
    "45.155.205.233": "known SSH brute-force scanner (public blocklists)",
    "185.220.101.1": "Tor exit node (public exit list)",
    "89.248.165.73": "known mass scanner (Shodan-class crawler)",
  };

  function inNet(ip, cidr) {
    const n = N[cidr];
    if (!n || ip.bits !== n.bits) return false;
    const mask = ((1n << BigInt(ip.bits)) - 1n) ^ ((1n << BigInt(ip.bits - n.prefix)) - 1n);
    return (ip.value & mask) === n.value;
  }
  const inAny = (ip, list) => list.some(c => inNet(ip, c));

  function classifyOffline(text) {
    const s = String(text).trim();
    const ip = parseIP(s);
    const flags = [], reasons = [];
    let scope = "public";

    let specialKind = null;
    for (const [cidr, label, kind] of SPECIAL) {
      if (inNet(ip, cidr)) { flags.push(kind); reasons.push(label); specialKind = kind; break; }
    }

    const zero = ip.value === 0n;
    if (inAny(ip, LOOPBACK)) {
      scope = "loopback"; flags.push("loopback");
      reasons.push("loopback address: only meaningful on the local machine");
    } else if (inAny(ip, LINKLOCAL)) {
      scope = "link-local"; flags.push("link-local");
      reasons.push("link-local address: same network segment only");
    } else if (inAny(ip, MULTICAST)) {
      scope = "multicast"; flags.push("multicast");
      reasons.push("multicast address: not a single host");
    } else if (zero) {
      scope = "unspecified"; flags.push("unspecified");
      reasons.push("unspecified address (0.0.0.0 / ::)");
    } else if (inAny(ip, PRIVATE)) {
      scope = "private"; flags.push("private");
      reasons.push("private (RFC1918/ULA) address: never routable on the internet");
    } else if (specialKind === "carrier") {
      scope = "carrier";
    } else if (specialKind === "reserved" || specialKind === "bogon") {
      scope = "reserved";
    }

    if (BUNDLED_BAD[s]) { flags.push("known-bad"); reasons.push(BUNDLED_BAD[s]); }
    return { version: ip.bits === 128 ? 6 : 4, scope, flags: [...new Set(flags)].sort(), reasons };
  }

  function verdictFrom(offline, api) {
    let score = 0;
    const reasons = offline.reasons.slice();
    if (api) {
      const conf = Number(api.abuseConfidenceScore || 0);
      score = conf;
      if (conf) reasons.push("AbuseIPDB confidence " + conf + "% over " + (api.totalReports || 0) + " report(s)");
      if (api.usageType) reasons.push("usage type: " + api.usageType);
      if (api.countryCode) reasons.push("country: " + api.countryCode);
      if (api.isWhitelisted) { reasons.push("whitelisted by AbuseIPDB"); score = Math.min(score, 10); }
    }
    if (offline.flags.includes("known-bad")) score = Math.max(score, 85);
    if (["private", "loopback", "link-local", "multicast"].includes(offline.scope)) score = 0;
    let verdict;
    if (score >= 75) verdict = "malicious";
    else if (score >= 25) verdict = "suspicious";
    else if (score > 0) verdict = "low-risk";
    else if (offline.scope === "public") verdict = "clean";
    else verdict = "not-applicable";
    return { score, verdict, reasons };
  }

  function check(ips, useSampleApi) {
    const results = [], errors = [];
    for (const raw of ips) {
      const s = String(raw).trim();
      if (!s) continue;
      let offline;
      try { offline = classifyOffline(s); }
      catch (e) { errors.push({ input: s, error: "not a valid IPv4 or IPv6 address" }); continue; }
      const api = useSampleApi ? sampleApi(s) : null;
      results.push(Object.assign({ ip: s, offline, api, source: useSampleApi ? "sample-intel" : "offline" }, verdictFrom(offline, api)));
    }
    results.sort((a, b) => b.score - a.score || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0));
    return { results, errors };
  }

  // Deterministic stand-in for real threat intel, so the demo can show scoring without a key.
  function sampleApi(ip) {
    if (ip === "45.155.205.233") return { abuseConfidenceScore: 100, totalReports: 412, countryCode: "NL", usageType: "Data Center/Web Hosting/Transit" };
    if (ip === "185.220.101.1") return { abuseConfidenceScore: 78, totalReports: 51, countryCode: "DE", usageType: "Tor exit node" };
    if (ip === "8.8.8.8") return { abuseConfidenceScore: 0, totalReports: 0, countryCode: "US", usageType: "Content Delivery Network" };
    if (ip.startsWith("41.")) return { abuseConfidenceScore: 34, totalReports: 9, countryCode: "ZA", usageType: "Fixed Line ISP" };
    return { abuseConfidenceScore: 0, totalReports: 0 };
  }

  root.IpEngine = { parseIP, classifyOffline, verdictFrom, check, sampleApi, BUNDLED_BAD };
})(typeof window !== "undefined" ? window : globalThis);
