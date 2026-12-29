"""Tests for the Errant CLI standard (docs/CLI-STANDARD.md): --fail-on, --timeout, errors, help, unreachable host.
Local TLS servers and localhost sockets only; the tool runs as a subprocess."""
import json
import os
import re
import socket
import threading
import time
import unittest

import contract_support as cs
from test_cert_watch import TOOL, Base

import sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import cert_watch as tool  # noqa: E402


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Std(Base):
    def cli(self, *a, **kw):
        env = {"SSL_CERT_FILE": self.pki.ca_file}
        env.update(kw.get("env", {}))
        return cs.run_cli(TOOL, a, env=env)


class TestFailOn(Std):
    def test_every_value_on_a_real_high_finding_and_a_clean_host(self):
        high = "localhost:%d" % self.serve("soon", days_valid=3)
        clean = "localhost:%d" % self.serve("ok", days_valid=200)
        # same codes as 2.0.0: high/medium/low gate on HIGH findings here, never always 0
        for level, want_high in (("high", 1), ("medium", 1), ("low", 1), ("never", 0)):
            with self.subTest(level=level):
                self.assertEqual(self.cli("--no-protocol-scan", "--fail-on", level, high)[0], want_high)
                self.assertEqual(self.cli("--no-protocol-scan", "--fail-on", level, clean)[0], 0)
        self.assertEqual(self.cli("--no-protocol-scan", high)[0], 1)  # the default is high

    def test_default_and_choices_in_the_parser(self):
        fo = [a for a in tool.build_parser()._actions if a.dest == "fail_on"][0]
        self.assertEqual((fo.default, list(fo.choices)), ("high", ["high", "medium", "low", "never"]))
        self.assertEqual(tool.ERRANT_CLI_INFO["fail_on_aliases"], {})

    def test_typo_is_suggested(self):
        rc, out, err = self.cli("--fail-on", "hihg", "localhost:1")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("tls-cert-watchdog: error: invalid value 'hihg' for --fail-on", err)
        self.assertIn("did you mean 'high'?", err)


class TestTimeout(Std):
    def test_timeout_limits_a_silent_server(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        held = []

        def accept():
            try:
                while True:
                    held.append(srv.accept()[0])  # accepts, never answers the TLS handshake
            except OSError:
                pass
        threading.Thread(target=accept, daemon=True).start()

        def close():
            srv.close()
            for c in held:
                c.close()
        self.addCleanup(close)
        t0 = time.time()
        rc, out, err = self.cli("--no-protocol-scan", "--timeout", "0.5", "--json", "127.0.0.1:%d" % srv.getsockname()[1])
        self.assertEqual(rc, 1, err)  # a host that does not answer is a HIGH finding
        self.assertLess(time.time() - t0, 10)
        self.assertIn("Connection failed", json.loads(out)["results"][0]["findings"][0]["message"])

    def test_timeout_value_is_checked(self):
        for bad in ("0", "-3", "soon", "inf"):
            rc, out, err = self.cli("--timeout", bad, "localhost:1")
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn("tls-cert-watchdog: error:", err)

    def test_help_names_it_under_network_with_default(self):
        rc, out, err = self.cli("--help")
        self.assertIn("\nNetwork:\n  --timeout SECONDS", out)
        self.assertIn("(default 10)", " ".join(out.split()))


class TestUnreachable(Std):
    def test_unreachable_host_is_exit_1_high_finding_and_no_legacy_line(self):
        rc, out, err = self.cli("--no-protocol-scan", "--timeout", "2", "--json", "127.0.0.1:%d" % closed_port())
        self.assertEqual(rc, 1)
        doc = json.loads(out)
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["results"][0]["findings"][0]["severity"], "HIGH")
        self.assertNotIn("legacy", err)
        self.assertEqual(err, "")
        self.assertEqual(tool.ERRANT_CLI_INFO["unreachable_exit"], 1)

    def test_unreachable_host_with_fail_on_never_is_0(self):
        rc, out, err = self.cli("--no-protocol-scan", "--timeout", "2", "--fail-on", "never", "127.0.0.1:%d" % closed_port())
        self.assertEqual(rc, 0)


class TestStandard(Std):
    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = self.cli()
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("usage: tls-cert-watchdog"), err[:50])
        self.assertIn("Exit codes:", err)

    def test_option_without_hosts_is_a_one_line_error(self):
        rc, out, err = self.cli("--json")
        self.assertEqual((rc, out), (2, ""))
        self.assertRegex(err, r"^tls-cert-watchdog: error: no hosts given \(.+\)\n$")

    def test_typo_in_a_flag_and_no_abbreviation(self):
        rc, out, err = self.cli("--warn-day", "3", "localhost:1")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("unknown option --warn-day (did you mean --warn-days?", err)
        rc, out, err = self.cli("--fail", "never", "localhost:1")
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --fail", err)

    def test_help_width_title_and_layout(self):
        rc, out, err = cs.run_cli(TOOL, ["--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
        self.assertEqual(rc, 0)
        self.assertLessEqual(max(len(line) for line in out.splitlines()), 80)
        self.assertNotIn("cert-watch ", out.replace("tls-cert-watchdog", ""))
        self.assertNotIn("cert_watch.py", out)
        summary = out.split("\n\n")[1].replace("\n", " ")
        self.assertRegex(summary, r"^Check .*\.$")
        for group in ("Target:", "Checks:", "Output:", "Failing:", "Network:", "Examples:", "Exit codes:"):
            self.assertIn("\n" + group + "\n", out)
        examples = [ln for ln in out.splitlines() if ln.startswith("  $ ")]
        self.assertTrue(2 <= len(examples) <= 4, examples)
        for code in "0123":
            self.assertRegex(out, r"\n  %s  " % code)
        self.assertIn("unreachable host is a", " ".join(out.split()))

    def test_version_and_json_name_the_command(self):
        rc, out, err = self.cli("--version")
        self.assertEqual(out.strip(), "tls-cert-watchdog 2.1.0")
        self.assertEqual(tool.__version__, "2.1.0")
        rc, out, err = self.cli("--no-protocol-scan", "--json", "localhost:%d" % self.serve("ok", days_valid=200))
        doc = json.loads(out)
        self.assertEqual((doc["tool"], doc["version"], doc["exit_code"]), ("tls-cert-watchdog", "2.1.0", rc))

    def test_every_error_line_uses_the_one_style(self):
        style = re.compile(r"^tls-cert-watchdog: error: .+ \(.+\)$")
        cases = [
            ["--file", os.path.join(self.tmp, "missing.txt")],
            ["gopher://example.com"],
            ["localhost:notaport"],
            ["--bogus", "localhost:1"],
            ["--starttls", "gopher", "localhost:1"],
            ["--warn-days", "many", "localhost:1"],
            ["--json"],
        ]
        for args in cases:
            with self.subTest(args=args):
                rc, out, err = self.cli(*args)
                self.assertEqual(rc, 2)
                for ln in err.strip().splitlines():
                    self.assertRegex(ln, style)
                self.assertNotIn("Traceback", err)

    def test_unexpected_error_is_exit_3_with_one_line(self):
        rc, out, err = self.cli("--no-protocol-scan", "localhost:1", env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertRegex(err, r"^tls-cert-watchdog: error: unexpected RuntimeError: .* \(.*\)\n$")

    def test_webhook_failure_is_an_error_line_and_keeps_the_exit_code(self):
        rc, out, err = self.cli("--no-protocol-scan", "--timeout", "2", "--webhook", "http://127.0.0.1:%d/h" % closed_port(),
                                "127.0.0.1:%d" % closed_port())
        self.assertEqual(rc, 1)
        self.assertRegex(err, r"^tls-cert-watchdog: error: webhook failed: .+ \(.+\)\n$")


if __name__ == "__main__":
    unittest.main()
