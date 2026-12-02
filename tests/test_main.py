import unittest
from main import analyze

class MailpathTests(unittest.TestCase):
    def test_received_hops_and_hosts(self):
        raw = "Subject: Test\nReceived: from relay.example by mx.example; Tue, 02 Dec 2025 10:00:00 +0000\nReceived: from sender.example by relay.example; Tue, 02 Dec 2025 09:59:00 +0000\n\n"
        r = analyze(raw)
        self.assertEqual(len(r["received_hops"]), 2)
        self.assertEqual(r["received_hops"][0]["from"], "relay.example")
        self.assertEqual(r["received_hops"][1]["by"], "relay.example")

    def test_authentication_results(self):
        r = analyze("Authentication-Results: mx; spf=pass; dkim=fail; dmarc=pass\n\n")
        self.assertEqual(r["authentication_results"][0]["spf"], ["pass"])
        self.assertEqual(r["authentication_results"][0]["dkim"], ["fail"])

    def test_bad_date_does_not_crash(self):
        r = analyze("Received: from a by b; not-a-date\n\n")
        self.assertIsNone(r["received_hops"][0]["date"])

if __name__ == "__main__": unittest.main()
