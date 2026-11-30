import contextlib, io, json, os, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import iprep as ip  # noqa: E402


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload).encode()

    def read(self, *a):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener(payload=None, exc=None):
    def _open(req, timeout=None):
        if exc:
            raise exc
        return FakeResponse(payload)
    return _open


def http_error(code):
    import urllib.error
    return urllib.error.HTTPError("http://x", code, "err", {}, io.BytesIO(b""))


API_OK = {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0,
                   "countryCode": "US", "usageType": "Content Delivery Network"}}


class TestClassify(unittest.TestCase):
    def scope(self, ip_str):
        return ip.classify_offline(ip_str)["scope"]

    def test_private_rfc1918(self):
        for a in ("10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1"):
            self.assertEqual(self.scope(a), "private", a)

    def test_not_private_boundaries(self):
        for a in ("172.15.255.255", "172.32.0.1", "11.0.0.1", "192.169.0.1"):
            self.assertEqual(self.scope(a), "public", a)

    def test_ipv6_ula_is_private(self):
        self.assertEqual(self.scope("fd12:3456::1"), "private")

    def test_loopback(self):
        self.assertEqual(self.scope("127.0.0.1"), "loopback")
        self.assertEqual(self.scope("127.255.255.254"), "loopback")
        self.assertEqual(self.scope("::1"), "loopback")

    def test_documentation_ranges_are_reserved_not_private(self):
        for a in ("192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1"):
            c = ip.classify_offline(a)
            self.assertEqual(c["scope"], "reserved", a)
            self.assertNotIn("private", c["flags"], a)
            self.assertTrue(any("documentation" in r for r in c["reasons"]), a)

    def test_cgnat(self):
        self.assertEqual(self.scope("100.64.0.1"), "carrier")

    def test_link_local(self):
        self.assertEqual(self.scope("169.254.1.1"), "link-local")
        self.assertEqual(self.scope("fe80::1"), "link-local")

    def test_multicast(self):
        self.assertEqual(self.scope("224.0.0.1"), "multicast")
        self.assertEqual(self.scope("ff02::1"), "multicast")

    def test_unspecified(self):
        self.assertEqual(self.scope("0.0.0.0"), "unspecified")

    def test_public(self):
        for a in ("8.8.8.8", "1.1.1.1", "2606:4700::1111"):
            self.assertEqual(self.scope(a), "public", a)

    def test_known_bad(self):
        c = ip.classify_offline("45.155.205.233")
        self.assertIn("known-bad", c["flags"])

    def test_invalid_raises(self):
        for bad in ("999.1.1.1", "1.2.3", "abc", "", "1.2.3.4.5", "::gg"):
            with self.assertRaises(ValueError, msg=bad):
                ip.classify_offline(bad)


class TestVerdict(unittest.TestCase):
    def test_known_bad_is_malicious(self):
        v = ip.verdict_from(ip.classify_offline("45.155.205.233"))
        self.assertEqual((v["verdict"], v["score"]), ("malicious", 85))

    def test_private_is_not_applicable(self):
        v = ip.verdict_from(ip.classify_offline("192.168.0.5"))
        self.assertEqual(v["verdict"], "not-applicable")

    def test_clean_public(self):
        v = ip.verdict_from(ip.classify_offline("8.8.8.8"))
        self.assertEqual(v["verdict"], "clean")

    def test_api_score_thresholds(self):
        for conf, exp in ((0, "clean"), (10, "low-risk"), (25, "suspicious"), (74, "suspicious"), (75, "malicious"), (100, "malicious")):
            v = ip.verdict_from(ip.classify_offline("8.8.8.8"), {"abuseConfidenceScore": conf})
            self.assertEqual(v["verdict"], exp, f"conf {conf}")

    def test_whitelist_caps_score(self):
        v = ip.verdict_from(ip.classify_offline("8.8.8.8"), {"abuseConfidenceScore": 90, "isWhitelisted": True})
        self.assertLessEqual(v["score"], 10)

    def test_api_reasons_are_included(self):
        v = ip.verdict_from(ip.classify_offline("8.8.8.8"), {"abuseConfidenceScore": 40, "totalReports": 12, "countryCode": "NL"})
        joined = " ".join(v["reasons"])
        self.assertIn("40%", joined); self.assertIn("12", joined); self.assertIn("NL", joined)


class TestCache(unittest.TestCase):
    def setUp(self):
        self.cache = {}

    def test_put_and_get(self):
        ip.cache_put(self.cache, "1.1.1.1", {"a": 1}, now=1000)
        self.assertEqual(ip.cache_get(self.cache, "1.1.1.1", now=1001), {"a": 1})

    def test_expiry(self):
        ip.cache_put(self.cache, "1.1.1.1", {"a": 1}, now=1000)
        self.assertIsNone(ip.cache_get(self.cache, "1.1.1.1", now=1000 + ip.CACHE_TTL + 1))

    def test_miss(self):
        self.assertIsNone(ip.cache_get(self.cache, "9.9.9.9"))

    def test_corrupt_file_is_ignored(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "c.json")
        open(p, "w").write("{not json")
        self.assertEqual(ip.load_cache(p), {})
        open(p, "wb").write(b"\xff\xfe")
        self.assertEqual(ip.load_cache(p), {})
        self.assertEqual(ip.load_cache(os.path.join(d, "missing.json")), {})

    def test_save_then_load(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "c.json")
        c = ip.cache_put({}, "1.1.1.1", {"x": 2})
        ip.save_cache(c, p)
        self.assertEqual(ip.cache_get(ip.load_cache(p), "1.1.1.1"), {"x": 2})

    def test_save_to_unwritable_path_does_not_raise(self):
        ip.save_cache({"a": 1}, "/proc/definitely/not/writable.json")


class TestCheck(unittest.TestCase):
    def test_offline_only(self):
        rep = ip.check(["8.8.8.8", "bad"], key=None, use_api=False, cache={})
        self.assertEqual(len(rep["results"]), 1)
        self.assertEqual(rep["errors"][0]["input"], "bad")

    def test_api_success_uses_api_and_caches(self):
        cache = {}
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache=cache, opener=opener(API_OK))
        self.assertEqual(rep["results"][0]["source"], "api")
        self.assertIn("8.8.8.8", cache)

    def test_second_call_hits_cache(self):
        cache = {}
        ip.check(["8.8.8.8"], key="k", use_api=True, cache=cache, opener=opener(API_OK))
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache=cache, opener=opener(exc=AssertionError("should not call")))
        self.assertEqual(rep["results"][0]["source"], "cache")

    def test_rate_limit_is_reported_not_fatal(self):
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache={}, opener=opener(exc=http_error(429)))
        self.assertIn("429", rep["errors"][0]["error"])
        self.assertEqual(rep["results"][0]["source"], "offline")

    def test_401_mentions_key(self):
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache={}, opener=opener(exc=http_error(401)))
        self.assertIn("401", rep["errors"][0]["error"])

    def test_timeout(self):
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache={}, opener=opener(exc=TimeoutError()))
        self.assertIn("timed out", rep["errors"][0]["error"])

    def test_bad_json(self):
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache={}, opener=opener(b"<html>oops</html>"))
        self.assertIn("invalid JSON", rep["errors"][0]["error"])

    def test_unexpected_shape(self):
        rep = ip.check(["8.8.8.8"], key="k", use_api=True, cache={}, opener=opener({"errors": [{"detail": "bad"}]}))
        self.assertIn("unexpected", rep["errors"][0]["error"])

    def test_no_key_means_no_network(self):
        rep = ip.check(["8.8.8.8"], key=None, use_api=True, cache={}, opener=opener(exc=AssertionError("no network")))
        self.assertEqual(rep["results"][0]["source"], "offline")

    def test_results_sorted_by_score_desc(self):
        rep = ip.check(["8.8.8.8", "45.155.205.233", "192.168.1.1"], key=None, use_api=False, cache={})
        scores = [r["score"] for r in rep["results"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_duplicates_are_all_reported(self):
        rep = ip.check(["8.8.8.8", "8.8.8.8"], key=None, use_api=False, cache={})
        self.assertEqual(len(rep["results"]), 2)

    def test_blank_entries_skipped(self):
        rep = ip.check(["", "  ", "8.8.8.8"], key=None, use_api=False, cache={})
        self.assertEqual(len(rep["results"]), 1)


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cache = os.path.join(self.d, "cache.json")

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        old = os.environ.pop("ABUSEIPDB_API_KEY", None)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = ip.main(list(argv))
                except SystemExit as e:
                    code = e.code
        finally:
            if old is not None:
                os.environ["ABUSEIPDB_API_KEY"] = old
        return code, out.getvalue(), err.getvalue()

    def test_json_output(self):
        code, out, _ = self.run_cli("8.8.8.8", "45.155.205.233", "--no-api", "--json", "--cache", self.cache)
        d = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(d["results"][0]["verdict"], "malicious")

    def test_exit_0_when_clean(self):
        self.assertEqual(self.run_cli("8.8.8.8", "--no-api", "--cache", self.cache)[0], 0)

    def test_file_input(self):
        f = os.path.join(self.d, "ips.txt")
        open(f, "w").write("8.8.8.8\n# comment\n\n192.168.1.1\n")
        code, out, _ = self.run_cli("--file", f, "--no-api", "--cache", self.cache, "--json")
        self.assertEqual(len(json.loads(out)["results"]), 2)

    def test_missing_file(self):
        code, _, err = self.run_cli("--file", os.path.join(self.d, "nope.txt"), "--no-api")
        self.assertEqual(code, 2); self.assertIn("not found", err)

    def test_no_arguments(self):
        self.assertEqual(self.run_cli()[0], 2)

    def test_invalid_ip_reported_in_text_mode(self):
        code, out, _ = self.run_cli("not-an-ip", "--no-api", "--cache", self.cache)
        self.assertIn("not a valid IPv4 or IPv6 address", out)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
