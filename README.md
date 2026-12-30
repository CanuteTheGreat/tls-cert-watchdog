# TLS Certificate Watchdog

A single-file, dependency-free Python script that checks TLS certificate expiry,
weak protocol versions, and common misconfigurations across any number of
hosts. No dependencies beyond the Python standard library (`ssl`, `socket`).

By **Errant Solutions** (errant.solutions), makers of [Rustinion](https://rustinion.com)
(device provisioning & monitoring), [/Dev/Out Digital](https://devout.digital) (security
awareness training), [OOPS!](https://oops.codes) (hands-on security labs), and [SSHerpa](https://ssherpa.app) (Android SSH client).

## Why

"Set a calendar reminder for cert renewal" doesn't scale past a handful of
domains, and most monitoring suites are overkill if all you want is "tell me
before something expires." This is a real, runnable, testable check — pipe it
into cron/CI and get a non-zero exit code before your customers see a browser
warning page.

## Install

```sh
pipx install tls-cert-watchdog                                                              # from PyPI; puts `tls-cert-watchdog` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/tls-cert-watchdog.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/tls-cert-watchdog.git@v2.1.0  # a pinned release
brew install canutethegreat/errant-tools/tls-cert-watchdog   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/tls-cert-watchdog                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.8+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/tls-cert-watchdog.py && python3 tls-cert-watchdog.py --help`.
The download is named like the command: `tls-cert-watchdog.py` (the old name `cert_watch.py` redirects).
Every [release](https://git.canutethegreat.com/CanuteTheGreat/tls-cert-watchdog/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```bash
tls-cert-watchdog example.com                          # default port 443
tls-cert-watchdog example.com:8443 api.example.com
tls-cert-watchdog --warn-days 21 example.com
tls-cert-watchdog smtp://mail.example.com              # STARTTLS on 25 (also: submission:// 587)
tls-cert-watchdog imap://mail.example.com pop3://mail.example.com ftp://files.example.com
tls-cert-watchdog postgres://db.example.com            # PostgreSQL SSLRequest on 5432
tls-cert-watchdog --starttls smtp mx.example.com:2525  # force a STARTTLS dialect
tls-cert-watchdog --file hosts.txt                     # one [scheme://]host[:port] per line
tls-cert-watchdog --json example.com                   # machine-readable
tls-cert-watchdog --fail-on medium example.com         # stricter CI gate
tls-cert-watchdog --timeout 5 example.com              # give up on a connection after 5 s
```

STARTTLS is picked automatically from the scheme or the well-known port (25/587
SMTP, 143 IMAP, 110 POP3, 21 FTP, 5432 PostgreSQL); `--starttls none` turns it off.

## Exit codes and JSON output

Exit codes (the shared Errant Solutions CLI contract, see [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)):

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` (default `high`) on any host |
| 1 | at least one such finding (expired, expiring soon, untrusted, legacy protocol accepted, weak cipher/signature/key...) |
| 2 | usage error, or a `--file` that can't be read |
| 3 | unexpected runtime error (one `error:` line on stderr, never a traceback) |

A host that can't be reached is reported as a HIGH finding ("Connection failed"), so it gives exit `1`, not `3`.
This stays as it is (it is documented, not a removed legacy code) and no extra stderr line is printed for it.

`--fail-on high|medium|low|never` (default `high`) sets the lowest severity that makes the exit code 1; `never`
always exits 0 for findings. The values are the same as before 2.1.0 and there are no aliases: the default `high`
gives exactly the exit codes of 2.0.0. With `--fail-on never` an unreachable host exits 0 too.

`--timeout SECONDS` (default 10) limits each connection (and the `--webhook` request).

Running the tool with no arguments prints the help on stderr and exits 2; options without any host
(`tls-cert-watchdog --json`) exit 2 with `no hosts given`. Every error is one line,
`tls-cert-watchdog: error: <what happened> (<what to do>)`, a mistyped option or value gets a `did you mean`
hint, and option names cannot be abbreviated.

`--json` prints one object: `schema_version` (currently 1), `tool`, `version`, `exit_code` and `results` (the per-host list that was the whole output before 2.0.0); the JSON Schema is [schema/tls-cert-watchdog.schema.json](schema/tls-cert-watchdog.schema.json).
`--quiet` (`-q`) prints nothing on stdout, so the exit code is the whole answer (`--webhook` still fires; errors always go to stderr).

## What it checks

- Certificate expiry, with a configurable warning window (`--warn-days`,
  default 14) and a MEDIUM-severity heads-up at 2x that window
- Verification failures (expired, self-signed, hostname mismatch, broken chain)
- **Every protocol version the server accepts**: TLS 1.0, 1.1, 1.2 and 1.3 are each
  tried on their own connection, so a server offering TLS 1.3 *and* TLS 1.0 is caught
  (HIGH; MEDIUM on opportunistic STARTTLS services); no TLS 1.3 is LOW.
  `--no-protocol-scan` does a single handshake instead.
- Negotiated protocol and cipher — flags SSLv3/TLS 1.0/1.1 and RC4/DES/EXPORT/NULL/MD5 suites
- **Key type and size** — RSA under 2048 bits, DSA and weak EC curves are HIGH
- Certificate signature algorithm — flags MD5/SHA-1 signatures
- **The chain the server sends** (Python 3.13+): every certificate's subject, issuer
  and expiry, and an intermediate that expires within `--warn-days` is HIGH
- Missing Subject Alternative Names (legacy CN-only certs)
- **OCSP and must-staple**: the certificate's OCSP responder URL and must-staple flag are
  reported; `--ocsp` asks the responder whether the certificate is revoked (HIGH if revoked;
  needs the server's chain, so Python 3.13+). The responder's signature is not verified.

`--chain` lists every certificate the server sent (subject, issuer, expiry) in the text report (Python 3.13+).
`--webhook URL` POSTs a JSON summary (`text`, `content`, `findings`: works with Slack, Mattermost and Discord webhooks) when there are findings at or above `--fail-on`.

Expiry, SAN, key and signature details are reported even when verification fails
(expired, self-signed, wrong hostname). `--timeout SECONDS` sets the
per-connection timeout (default 10). Hosts can be `host`, `host:port`,
`[ipv6]` or `[ipv6]:port`, optionally with a scheme; `--file` accepts `#` comments.

## Example cron entry

```cron
0 6 * * * tls-cert-watchdog --file /etc/cert-watch/hosts.txt || mail -s "Cert issue" you@example.com < /dev/null
```

## License

MIT — see LICENSE. Free to use, modify, and redistribute. If it saves
you time, [pay what you think it's worth here](https://buy.stripe.com/9B6eVdgKB43dd1Je081VK02) —
or check out [Rustinion](https://rustinion.com) for full fleet-wide monitoring
with alerting, dashboards, and SLOs.

## Roadmap ideas (not yet built)
- Webhook/Slack notification mode
- Checking that the server actually staples an OCSP response (needs a TLS client the stdlib does not have)
- (HSTS and other security headers: see http-header-auditor)

## Tests

`tests/` runs every check against real local TLS servers (expired,
expiring, self-signed, wrong-host, CN-only, SHA-1-signed, TLS 1.0/1.1-only,
NULL-cipher) on Python 3.8 and current Python in Forgejo CI:
`sh ci/run-tests.sh 3.13` reproduces it locally (needs docker).
