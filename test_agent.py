import unittest
import pickle
import agent_core as ac

with open("models.pkl", "rb") as f:
    _m = pickle.load(f)
VEC = _m["cat_vectorizer"]
CLF = _m["categorizer"]


class TestCorrectness(unittest.TestCase):

    def test_auth_allows_sandbox(self):
        self.assertTrue(ac.authorization_gate("http://127.0.0.1:5000/login"))

    def test_auth_blocks_external(self):
        with self.assertRaises(PermissionError):
            ac.authorization_gate("http://evil.com")

    def test_auth_blocks_lookalike(self):
        with self.assertRaises(PermissionError):
            ac.authorization_gate("http://127.0.0.1.evil.com")

    def test_auth_blocks_addresses_that_only_start_like_the_sandbox(self):
        for url in ("http://127.0.0.1:5000.evil.com/", "http://localhost:50001/", "http://127.0.0.1:5000@evil.com/",
                    "http://evil.com\\@127.0.0.1:5000/", "https://127.0.0.1:5000/", "http://127.0.0.1:port/"):
            with self.subTest(url), self.assertRaises(PermissionError):
                ac.authorization_gate(url)

    def test_decision_login_is_sqli(self):
        d = ac.decide_attacks("/login", ["username", "password"])
        self.assertTrue(any(a == "sqli" for a, _ in d))

    def test_decision_url_is_ssrf(self):
        d = ac.decide_attacks("/fetch", ["url"])
        self.assertTrue(any(a == "ssrf" for a, _ in d))

    def test_classify_sqli(self):
        self.assertEqual(ac.classify_payload("' OR 1=1 --", VEC, CLF), "sqli")

    def test_classify_xss(self):
        self.assertEqual(ac.classify_payload("<script>alert(1)</script>", VEC, CLF), "xss")

    def test_obfuscate_makes_variants(self):
        self.assertEqual(len(ac.obfuscate("' OR 1=1 --")), 4)

    def test_explain_returns_patterns(self):
        pred, top = ac.explain_payload("' OR 1=1 --", VEC, CLF)
        self.assertEqual(pred, "sqli")
        self.assertGreater(len(top), 0)


class TestWeaknessDetection(unittest.TestCase):

    def test_empty_input_does_not_crash(self):
        self.assertIsNone(ac.classify_payload("", VEC, CLF))
        self.assertEqual(ac.obfuscate(""), [])

    def test_none_inputs_handled(self):
        result = ac.decide_attacks("/login", None)
        self.assertIsInstance(result, list)

    def test_auth_rejects_empty_url(self):
        with self.assertRaises(ValueError):
            ac.authorization_gate("")

    def test_auth_rejects_none(self):
        with self.assertRaises(ValueError):
            ac.authorization_gate(None)

    def test_benign_input_low_confidence(self):
        conf = ac.confidence_score("hello", VEC, CLF)
        self.assertLessEqual(conf, 1.0)

    def test_obfuscated_payload_still_classifiable(self):
        variants = ac.obfuscate("' OR 1=1 --")
        still_sqli = sum(1 for v in variants
                         if ac.classify_payload(v, VEC, CLF) == "sqli")
        self.assertGreater(still_sqli, 0)

    def test_very_long_payload_handled(self):
        huge = "' OR 1=1 -- " + "A" * 5000
        result = ac.classify_payload(huge, VEC, CLF)
        self.assertIsNotNone(result)

    def test_unknown_field_defaults_gracefully(self):
        d = ac.decide_attacks("/xyz", ["zzz"])
        self.assertIsInstance(d, list)

    def test_special_chars_do_not_crash(self):
        weird = "'; DROP TABLE users; -- \\x00 \\u202e"
        result = ac.classify_payload(weird, VEC, CLF)
        self.assertIsNotNone(result)


class TestCoverage(unittest.TestCase):

    def test_load_payloads_works(self):
        records = ac.load_payloads("WEB_APPLICATION_PAYLOADS.jsonl")
        self.assertGreater(len(records), 400)
        self.assertIn("payload", records[0])

    def test_confidence_empty_is_zero(self):
        self.assertEqual(ac.confidence_score("", VEC, CLF), 0.0)

    def test_explain_empty_returns_none(self):
        pred, top = ac.explain_payload("", VEC, CLF)
        self.assertIsNone(pred)
        self.assertEqual(top, [])

    def test_confidence_real_payload(self):
        conf = ac.confidence_score("' OR 1=1 --", VEC, CLF)
        self.assertGreater(conf, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
