"""The words of tls-cert-watchdog's own usage errors and help (the shared parser's are in test_errant_parser.py):
every message with its exit code on stderr and nothing on stdout. No network: a closed local port and files."""
import os
import re
import socket
import sys
import tempfile
import unittest

import contract_support as cs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "cert_watch.py")


def cli(*args, stdin=None):
    return cs.run_cli(TOOL, args, stdin=stdin)


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestUsageErrors(unittest.TestCase):
    def test_a_file_that_cannot_be_read(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope.txt")
        rc, out, err = cli("--file", missing)
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "tls-cert-watchdog: error: cannot read --file %s: [Errno 2] No such file or directory: %r "
                              "(check the path and its permissions)\n" % (missing, missing))

    def test_a_bad_target(self):
        rc, out, err = cli("gopher://example.invalid")
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "tls-cert-watchdog: error: bad [scheme://]host[:port]: unknown scheme gopher:// (use "
                              "ftp, https, imap, pop3, postgres, postgresql, smtp, submission, tls) (write targets like example.com, "
                              "example.com:8443 or smtp://mail.example.com)\n")

    def test_no_hosts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# only a comment\n\n   \n")
        rc, out, err = cli("--file", f.name)
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "tls-cert-watchdog: error: no hosts given (pass host names as arguments or list them in --file)\n")

    def test_a_failed_webhook_is_reported_and_keeps_the_exit_code(self):
        dead = closed_port()
        rc, out, err = cli("--no-protocol-scan", "--timeout", "2", "--webhook", "http://127.0.0.1:%d/hook" % dead,
                           "127.0.0.1:%d" % closed_port())
        self.assertEqual(rc, 1)  # the unreachable host is a HIGH finding; the webhook error does not change it
        lines = [ln for ln in err.splitlines() if ln.startswith("tls-cert-watchdog: error: ")]
        self.assertEqual(len(lines), 1, err)
        self.assertTrue(lines[0].endswith(" (check the URL and that the receiver is reachable; the exit code is unchanged)"), lines[0])

    def test_comments_and_blank_lines_in_the_file(self):
        port = closed_port()
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# a comment\n127.0.0.1:%d # two # hashes\n\n" % port)
        rc, out, err = cli("--no-protocol-scan", "--timeout", "2", "--file", f.name)
        self.assertEqual(rc, 1)
        self.assertIn("127.0.0.1:%d" % port, out)
        self.assertNotIn("hashes", out + err)


class TestHelp(unittest.TestCase):
    def test_help_words(self):
        rc, out, err = cli("--help")
        self.assertEqual((rc, err), (0, ""))
        text = re.sub(r"\s+", " ", out)
        self.assertIn("--file FILE file with one [scheme://]host[:port] per line", text)
        self.assertIn("exit 1 when a finding is at or above this severity; never = always exit 0 for findings (default high). "
                      "HIGH = expired or expiring within --warn-days, untrusted or mismatched, weak cipher, signature or key, "
                      "a legacy protocol (not on STARTTLS), or a host that cannot be reached.", text)
        self.assertIn("give up on each connection (and the webhook request) after SECONDS (default 10)", text)


class TestTargets(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, ROOT)
        import cert_watch
        self.tool = cert_watch

    def test_parse_host(self):
        p = self.tool.parse_host
        self.assertEqual(p("example.com"), ("example.com", 443))
        self.assertEqual(p(" example.com:8443 "), ("example.com", 8443))
        self.assertEqual(p("[::1]"), ("::1", 443))
        self.assertEqual(p("[::1]:993"), ("::1", 993))
        self.assertEqual(p("2001:db8::1"), ("2001:db8::1", 443))
        self.assertEqual(p("example.com", 25), ("example.com", 25))

    def test_parse_target_schemes_and_ports(self):
        p = self.tool.parse_target
        self.assertEqual(p("example.com"), ("example.com", 443, ""))
        self.assertEqual(p("smtp://mail.example.com"), ("mail.example.com", 25, "smtp"))
        self.assertEqual(p("HTTPS://example.com/"), ("example.com", 443, ""))
        self.assertEqual(p("example.com:25"), ("example.com", 25, "smtp"))
        self.assertEqual(p("example.com:8443", "none"), ("example.com", 8443, ""))
        self.assertEqual(p("example.com:8443", "imap"), ("example.com", 8443, "imap"))
        with self.assertRaises(ValueError):
            p("gopher://example.com")


if __name__ == "__main__":
    unittest.main()
