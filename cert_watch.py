#!/usr/bin/env python3
"""
tls-cert-watchdog: TLS certificate expiry and configuration watchdog
=====================================================================

Checks one or more hosts for TLS certificate expiry, the protocol versions
the server accepts (TLS 1.0-1.3, each tried separately), weak ciphers, key
size, intermediate-certificate expiry and common misconfigurations (missing
SAN entries, self-signed / untrusted / hostname-mismatched certs, MD5/SHA-1
signature algorithms). Works on STARTTLS services too: SMTP, submission,
IMAP, POP3, FTP and PostgreSQL. Stdlib only (ssl + socket), no dependencies.

STARTTLS is used automatically for smtp:// submission:// imap:// pop3:// ftp://
postgres:// targets and for the well-known ports 25, 587, 143, 110, 21 and 5432.
An unreachable host is a HIGH finding ("Connection failed") and so exit 1.
See README.md and docs/CLI-CONTRACT.md.

Copyright (c) 2026 Errant Solutions. MIT licensed.
"""
__version__ = "2.1.0"

import argparse
import datetime
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import tempfile
import urllib.request
import warnings

# Signature algorithms that should no longer appear on a served certificate.
WEAK_SIG_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
}
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
PROTOCOL_VERSIONS = [("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3")]
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 5432: "postgres"}
SCHEMES = {"https": ("", 443), "tls": ("", 443), "smtp": ("smtp", 25), "submission": ("smtp", 587),
           "imap": ("imap", 143), "pop3": ("pop3", 110), "ftp": ("ftp", 21), "postgres": ("postgres", 5432),
           "postgresql": ("postgres", 5432)}
KEY_OIDS = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519",
            "1.3.101.113": "Ed448", "1.2.840.10040.4.1": "DSA"}
EC_CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
             "1.3.132.0.10": ("secp256k1", 256), "1.2.840.10045.3.1.1": ("P-192", 192), "1.3.132.0.33": ("P-224", 224)}
WEAK_CIPHER_MARKERS = ("RC4", "DES", "EXPORT", "NULL", "MD5")


def _der_read(der: bytes, i: int):
    """Read one DER TLV at offset i -> (tag, content_start, content_end)."""
    tag = der[i]
    length = der[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(der[i:i + n], "big")
        i += n
    return tag, i, i + length


def _oid_to_str(raw: bytes) -> str:
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def signature_oid(der: bytes):
    """OID of Certificate.signatureAlgorithm (RFC 5280 s4.1.1.2), or None."""
    try:
        _, start, _ = _der_read(der, 0)               # Certificate SEQUENCE
        _, _, tbs_end = _der_read(der, start)          # tbsCertificate
        _, alg_start, _ = _der_read(der, tbs_end)      # signatureAlgorithm SEQUENCE
        tag, o_start, o_end = _der_read(der, alg_start)
        return _oid_to_str(der[o_start:o_end]) if tag == 0x06 else None
    except (IndexError, ValueError):
        return None


def public_key_info(der: bytes):
    """(algorithm, bits, curve) of the certificate's SubjectPublicKeyInfo, or None."""
    try:
        _, start, _ = _der_read(der, 0)                 # Certificate
        tag, i, tbs_end = _der_read(der, start)          # tbsCertificate
        tag, _, end = _der_read(der, i)
        if tag == 0xA0:                                  # [0] version
            i = end
        for _ in range(5):                               # serial, signature, issuer, validity, subject
            _, _, i = _der_read(der, i)
        _, spki_start, _ = _der_read(der, i)             # SubjectPublicKeyInfo
        _, alg_start, alg_end = _der_read(der, spki_start)
        _, o_start, o_end = _der_read(der, alg_start)
        alg = KEY_OIDS.get(_oid_to_str(der[o_start:o_end]), _oid_to_str(der[o_start:o_end]))
        if alg == "RSA":
            _, b_start, b_end = _der_read(der, alg_end)  # BIT STRING
            _, r_start, _ = _der_read(der, b_start + 1)  # RSAPublicKey
            _, n_start, n_end = _der_read(der, r_start)
            return alg, int.from_bytes(der[n_start:n_end], "big").bit_length(), None
        if alg == "EC":
            tag, p_start, p_end = _der_read(der, o_end)
            curve, bits = EC_CURVES.get(_oid_to_str(der[p_start:p_end]), (_oid_to_str(der[p_start:p_end]), None))
            return alg, bits, curve
        if alg in ("Ed25519", "Ed448"):
            return alg, 256 if alg == "Ed25519" else 456, None
        return alg, None, None
    except (IndexError, ValueError):
        return None


def decode_der_cert(der: bytes) -> dict:
    """Decode a DER certificate into the same dict shape getpeercert() returns.

    getpeercert() returns an EMPTY dict whenever verification was disabled,
    which is exactly the case we need it for (expired/self-signed/mismatched
    certs), so decode the raw certificate ourselves via the stdlib's own
    decoder instead.
    """
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return decoder(path)
    except Exception:
        return {}
    finally:
        os.unlink(path)


OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_OCSP = "1.3.6.1.5.5.7.48.1"
OID_TLS_FEATURE = "1.3.6.1.5.5.7.1.24"
OCSP_STATUS = {0: "successful", 1: "malformedRequest", 2: "internalError", 3: "tryLater",
               5: "sigRequired", 6: "unauthorized"}


def _children(der: bytes, start: int, end: int):
    """TLVs directly inside [start, end) -> [(tag, content_start, content_end, tlv_start)]."""
    out, i = [], start
    while i < end:
        tag, cs, ce = _der_read(der, i)
        out.append((tag, cs, ce, i))
        i = ce
    return out


def _tbs_fields(der: bytes):
    """Child TLVs of tbsCertificate: [(tag, content_start, content_end, tlv_start)]."""
    _, start, _ = _der_read(der, 0)
    _, i, tbs_end = _der_read(der, start)
    return _children(der, i, tbs_end)


def cert_extensions(der: bytes) -> dict:
    """{oid: value bytes (the extnValue OCTET STRING content)} of a DER certificate; {} on bad input."""
    try:
        for tag, cs, ce, _ in _tbs_fields(der):
            if tag == 0xA3:                                   # [3] extensions
                _, es, ee = _der_read(der, cs)
                found = {}
                for _, xs, xe, _ in _children(der, es, ee):    # each Extension
                    parts = _children(der, xs, xe)
                    oid = _oid_to_str(der[parts[0][1]:parts[0][2]])
                    val = parts[-1]                            # extnValue (after the optional critical flag)
                    found[oid] = der[val[1]:val[2]]
                return found
    except (IndexError, ValueError):
        pass
    return {}


def ocsp_info(der: bytes):
    """(OCSP responder URLs from Authority Information Access, must-staple flag) of a certificate."""
    ext = cert_extensions(der)
    urls = []
    aia = ext.get(OID_AIA)
    if aia:
        try:
            _, s0, e0 = _der_read(aia, 0)
            for _, xs, xe, _ in _children(aia, s0, e0):        # AccessDescription
                parts = _children(aia, xs, xe)
                if _oid_to_str(aia[parts[0][1]:parts[0][2]]) == OID_OCSP and parts[1][0] == 0x86:
                    urls.append(aia[parts[1][1]:parts[1][2]].decode("ascii", "replace"))
        except (IndexError, ValueError):
            pass
    must_staple = False
    feat = ext.get(OID_TLS_FEATURE)                           # SEQUENCE OF INTEGER; 5 = status_request
    if feat:
        try:
            _, s0, e0 = _der_read(feat, 0)
            must_staple = any(feat[a:b] == b"\x05" for t, a, b, _ in _children(feat, s0, e0) if t == 0x02)
        except (IndexError, ValueError):
            pass
    return urls, must_staple


def ocsp_cert_id(der: bytes, issuer_der: bytes) -> bytes:
    """DER CertID (RFC 6960 s4.1.1, SHA-1) for a certificate and the certificate that issued it."""
    f = _tbs_fields(der)
    i = 1 if f[0][0] == 0xA0 else 0
    serial = der[f[i][3]:f[i][2]]                              # whole INTEGER TLV
    issuer_name = der[f[i + 2][3]:f[i + 2][2]]                 # whole issuer Name TLV
    sf = _tbs_fields(issuer_der)
    j = 1 if sf[0][0] == 0xA0 else 0
    _, spki_s, spki_e = _der_read(issuer_der, sf[j + 5][3])
    parts = _children(issuer_der, spki_s, spki_e)
    key = issuer_der[parts[1][1] + 1:parts[1][2]]              # subjectPublicKey bits (skip unused-bits byte)

    def tlv(tag, body):
        n = len(body)
        head = bytes([tag, n]) if n < 128 else bytes([tag, 0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        return head + body
    sha1 = tlv(0x30, tlv(0x06, bytes.fromhex("2b0e03021a")) + b"\x05\x00")
    return tlv(0x30, sha1 + tlv(0x04, hashlib.sha1(issuer_name).digest())
               + tlv(0x04, hashlib.sha1(key).digest()) + serial)


def build_ocsp_request(cert_id: bytes) -> bytes:
    def tlv(tag, body):
        n = len(body)
        head = bytes([tag, n]) if n < 128 else bytes([tag, 0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        return head + body
    return tlv(0x30, tlv(0x30, tlv(0x30, tlv(0x30, cert_id))))   # OCSPRequest > TBSRequest > requestList > Request


def parse_ocsp_response(data: bytes, cert_id: bytes):
    """-> (state, detail): state is good/revoked/unknown/error. Does not verify the responder's signature."""
    try:
        _, s0, e0 = _der_read(data, 0)
        top = _children(data, s0, e0)
        code = int.from_bytes(data[top[0][1]:top[0][2]], "big")
        if code != 0:
            return "error", "responder answered %s" % OCSP_STATUS.get(code, "status %d" % code)
        _, rs, re_ = _der_read(data, top[1][1])                # responseBytes SEQUENCE
        rb = _children(data, rs, re_)
        _, os_, oe = _der_read(data, rb[1][3])                 # OCTET STRING holding BasicOCSPResponse
        basic = data[os_:oe]
        _, bs, be = _der_read(basic, 0)
        _, ts, te = _der_read(basic, bs)                       # tbsResponseData
        fields = _children(basic, ts, te)
        k = 1 if fields[0][0] == 0xA0 else 0
        singles = fields[k + 2]                                # after responderID, producedAt
        for _, ss, se, _ in _children(basic, singles[1], singles[2]):
            sr = _children(basic, ss, se)
            if basic[sr[0][3]:sr[0][2]] != cert_id:
                continue
            st = sr[1]
            if st[0] == 0x80:
                return "good", "good"
            if st[0] == 0xA1:
                return "revoked", "revoked"
            return "unknown", "responder does not know this certificate"
        return "error", "response is for a different certificate"
    except (IndexError, ValueError):
        return "error", "unparseable OCSP response"


def ocsp_query(url: str, cert_id: bytes, timeout: float):
    if not url.lower().startswith(("http://", "https://")):
        return "error", "unsupported responder URL scheme"
    req = urllib.request.Request(url, data=build_ocsp_request(cert_id),
                                 headers={"Content-Type": "application/ocsp-request", "Accept": "application/ocsp-response"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(1 << 20)
    except Exception as e:
        return "error", "responder %s unreachable: %s" % (url, e)
    return parse_ocsp_response(body, cert_id)


class StartTLSError(OSError):
    pass


def _reply(f):
    """One (possibly multi-line) SMTP/FTP reply -> (code, lines)."""
    lines = []
    while True:
        line = f.readline(4096).decode("utf-8", "replace").rstrip("\r\n")
        if not line:
            raise StartTLSError("server closed the connection")
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            return line[:3], lines


def _negotiate_starttls(sock, starttls):
    f = sock.makefile("rb")
    if starttls == "smtp":
        code, _ = _reply(f)
        if code != "220":
            raise StartTLSError("SMTP greeting was %s" % code)
        sock.sendall(b"EHLO cert-watch.invalid\r\n")
        code, lines = _reply(f)
        if code != "250" or not any(l[4:].strip().upper() == "STARTTLS" for l in lines):
            raise StartTLSError("SMTP server does not offer STARTTLS")
        sock.sendall(b"STARTTLS\r\n")
        code, _ = _reply(f)
        if code != "220":
            raise StartTLSError("SMTP STARTTLS refused (%s)" % code)
    elif starttls == "imap":
        if not f.readline(4096).startswith(b"* OK"):
            raise StartTLSError("unexpected IMAP greeting")
        sock.sendall(b"a1 STARTTLS\r\n")
        while True:
            line = f.readline(4096)
            if not line:
                raise StartTLSError("server closed the connection")
            if line.startswith(b"a1 "):
                if not line.startswith(b"a1 OK"):
                    raise StartTLSError("IMAP STARTTLS refused: %s" % line.decode("utf-8", "replace").strip())
                break
    elif starttls == "pop3":
        if not f.readline(4096).startswith(b"+OK"):
            raise StartTLSError("unexpected POP3 greeting")
        sock.sendall(b"STLS\r\n")
        if not f.readline(4096).startswith(b"+OK"):
            raise StartTLSError("POP3 STLS refused")
    elif starttls == "ftp":
        code, _ = _reply(f)
        if code != "220":
            raise StartTLSError("FTP greeting was %s" % code)
        sock.sendall(b"AUTH TLS\r\n")
        code, _ = _reply(f)
        if code != "234":
            raise StartTLSError("FTP AUTH TLS refused (%s)" % code)
    elif starttls == "postgres":
        sock.sendall(struct.pack("!ii", 8, 80877103))  # SSLRequest
        if sock.recv(1) != b"S":
            raise StartTLSError("PostgreSQL server does not accept SSL")
    elif starttls:
        raise StartTLSError("unknown STARTTLS protocol %r" % starttls)


def _connect(host, port, timeout, starttls=""):
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        _negotiate_starttls(sock, starttls)
    except Exception:
        sock.close()
        raise
    return sock


def _chain_ders(ssock):
    """Certificates the server sent (Python 3.13+), as DER bytes."""
    get = getattr(ssock, "get_unverified_chain", None)
    if get is None:
        return None
    try:
        return [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in (get() or [])]
    except Exception:
        return None


def _handshake(host, port, ctx, timeout, starttls=""):
    with _connect(host, port, timeout, starttls) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            return der, ssock.version(), ssock.cipher(), _chain_ders(ssock)


def probe_protocols(host, port, timeout, starttls=""):
    """Try each TLS version on its own. True = accepted, False = refused,
    None = this client's OpenSSL can't speak that version, so it couldn't be tested."""
    out = {}
    for name, attr in PROTOCOL_VERSIONS:
        version = getattr(ssl.TLSVersion, attr, None)
        ctx = _permissive_context()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0/1.1 are deprecated: that's the point
                ctx.minimum_version = version
                ctx.maximum_version = version
        except (ValueError, AttributeError, ssl.SSLError):
            out[name] = None
            continue
        if attr == "TLSv1_3" and not getattr(ssl, "HAS_TLSv1_3", False):
            out[name] = None
            continue
        try:
            _, got, _, _ = _handshake(host, port, ctx, timeout, starttls)
            out[name] = got == name
        except ssl.SSLError as e:
            msg = str(e).lower()
            out[name] = None if ("no protocols available" in msg or "no ciphers available" in msg) else False
        except StartTLSError:
            out[name] = False
        except OSError:
            out[name] = False
    return out


def _permissive_context():
    """Accept anything the server offers, so legacy protocols/ciphers can be
    identified and reported instead of surfacing as a bare handshake error."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def check_host(host: str, port: int, warn_days: int, timeout: float = 10, starttls: str = "",
               scan_protocols: bool = True, ocsp: bool = False) -> dict:
    result = {"host": host, "port": port, "starttls": starttls or None, "findings": [], "ok": True}
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    def finding(severity, message):
        result["findings"].append({"severity": severity, "message": message})
        if severity == "HIGH":
            result["ok"] = False

    # First pass: full verification (catches self-signed / untrusted chain /
    # hostname mismatch / expiry) with the platform's modern defaults.
    first_error = None
    try:
        der, proto, cipher, chain = _handshake(host, port, ctx, timeout, starttls)
    except StartTLSError as e:
        finding("HIGH", f"STARTTLS ({starttls}) failed: {e}")
        return result
    except ssl.SSLCertVerificationError as e:
        finding("HIGH", f"Certificate verification failed: {e.verify_message}")
        der = None
    except ssl.SSLError as e:
        # Handshake refused under modern defaults -- usually a server that
        # only speaks a legacy protocol/cipher. Identified below.
        der = None
        first_error = e
    except (socket.timeout, OSError) as e:
        finding("HIGH", f"Connection failed: {e}")
        return result

    if der is None:
        # Retry without verification and with legacy protocols allowed, just
        # to still report expiry/protocol/cipher information.
        try:
            der, proto, cipher, chain = _handshake(host, port, _permissive_context(), timeout, starttls)
        except Exception as e2:
            if first_error is not None:
                finding("HIGH", f"TLS handshake failed: {first_error}")
            else:
                finding("HIGH", f"Could not retrieve certificate at all: {e2}")
            return result
        if first_error is not None and proto not in WEAK_PROTOCOLS and not (
                cipher and any(m in cipher[0] for m in WEAK_CIPHER_MARKERS)):
            finding("HIGH", f"TLS handshake failed with modern client defaults: {first_error}")

    cert = decode_der_cert(der) if der else {}

    # Expiry check
    not_after = cert.get("notAfter")
    if not_after:
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        days_left = (expiry - now).days
        result["expires"] = expiry.isoformat()
        result["days_left"] = days_left
        if days_left < 0:
            finding("HIGH", f"Certificate EXPIRED {-days_left} day(s) ago ({expiry.date()}).")
        elif days_left <= warn_days:
            finding("HIGH", f"Certificate expires in {days_left} day(s) ({expiry.date()}) — inside the {warn_days}-day warning window.")
        elif days_left <= warn_days * 2:
            finding("MEDIUM", f"Certificate expires in {days_left} day(s) ({expiry.date()}).")
    elif der:
        finding("MEDIUM", "Could not decode the certificate's validity dates.")

    # Protocol version check
    if proto in WEAK_PROTOCOLS:
        finding("HIGH", f"Negotiated weak/legacy protocol: {proto}.")
    result["protocol"] = proto

    # Cipher check (very old/export-grade ciphers)
    if cipher:
        cipher_name = cipher[0]
        result["cipher"] = cipher_name
        if any(m in cipher_name for m in WEAK_CIPHER_MARKERS):
            finding("HIGH", f"Weak cipher negotiated: {cipher_name}.")

    # Signature algorithm check
    oid = signature_oid(der) if der else None
    if oid in WEAK_SIG_OIDS:
        finding("HIGH", f"Certificate is signed with a weak algorithm: {WEAK_SIG_OIDS[oid]}.")
    if oid:
        result["signature_oid"] = oid

    # SAN sanity check
    if cert:
        san = cert.get("subjectAltName", ())
        san_names = [v for k, v in san if k == "DNS"]
        result["san"] = san_names
        if not san_names:
            finding("MEDIUM", "No Subject Alternative Names present (legacy CN-only cert).")

    # Public key type and size
    key = public_key_info(der) if der else None
    if key:
        alg, bits, curve = key
        result["key"] = {"type": alg, "bits": bits, "curve": curve}
        if alg == "RSA" and bits and bits < 2048:
            finding("HIGH", f"RSA key is only {bits} bits (2048 is the minimum CAs and browsers accept).")
        elif alg == "EC" and bits and bits < 256:
            finding("HIGH", f"EC key on weak curve {curve} ({bits} bits).")
        elif alg == "EC" and curve not in ("P-256", "P-384", "P-521"):
            finding("MEDIUM", f"EC key on non-standard curve {curve}.")
        elif alg == "DSA":
            finding("HIGH", "DSA certificate key (no longer accepted by browsers).")

    # Chain the server sent (Python 3.13+): intermediates about to expire break every client
    if chain:
        result["chain"] = []
        for i, c in enumerate(chain):
            info = decode_der_cert(c)
            entry = {"subject": _dn(info.get("subject")), "issuer": _dn(info.get("issuer")),
                     "not_after": info.get("notAfter")}
            result["chain"].append(entry)
            if i == 0 or not info.get("notAfter"):
                continue
            exp = datetime.datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc)
            left = (exp - datetime.datetime.now(datetime.timezone.utc)).days
            if left < 0:
                finding("HIGH", f"Chain certificate '{entry['subject']}' EXPIRED {-left} day(s) ago.")
            elif left <= warn_days:
                finding("HIGH", f"Chain certificate '{entry['subject']}' expires in {left} day(s).")

    # OCSP: responder URL and must-staple from the certificate; --ocsp also asks the responder
    if der:
        urls, must_staple = ocsp_info(der)
        result["ocsp"] = {"urls": urls, "must_staple": must_staple}
        if ocsp:
            if not urls:
                result["ocsp"]["status"] = "no-responder"
                if must_staple:
                    finding("MEDIUM", "Certificate is must-staple but names no OCSP responder.")
            elif not chain or len(chain) < 2:
                result["ocsp"]["status"] = "skipped"
                finding("LOW", "OCSP not checked: the issuer certificate is needed and the server's chain "
                               "is unavailable (needs Python 3.13+ and a server that sends its intermediate).")
            else:
                state, detail = ocsp_query(urls[0], ocsp_cert_id(der, chain[1]), timeout)
                result["ocsp"]["status"] = state
                if state == "revoked":
                    finding("HIGH", "Certificate has been REVOKED (OCSP responder %s)." % urls[0])
                elif state == "unknown":
                    finding("MEDIUM", "OCSP responder %s does not know this certificate." % urls[0])
                elif state == "error":
                    finding("LOW", "OCSP check failed: %s." % detail)
        if must_staple:
            result["ocsp"]["note"] = "must-staple: clients refuse the certificate if the server does not staple a response"

    # Every protocol version the server accepts, not just the negotiated one
    if scan_protocols:
        offered = probe_protocols(host, port, timeout, starttls)
        result["protocols"] = offered
        legacy = [v for v in ("TLSv1", "TLSv1.1") if offered.get(v)]
        if legacy and proto not in WEAK_PROTOCOLS:
            # opportunistic STARTTLS mail/db: legacy TLS still beats plaintext, so one notch lower
            finding("MEDIUM" if starttls else "HIGH", f"Server still accepts legacy {' and '.join(legacy)} (negotiated {proto} only because "
                            f"this client prefers it; old clients and downgrade attacks get the legacy version).")
        if offered.get("TLSv1.3") is False and offered.get("TLSv1.2"):
            finding("LOW", "TLS 1.3 is not offered.")
        untested = [v for v, ok in offered.items() if ok is None]
        if untested:
            result["protocols_untested"] = untested

    return result


def _dn(parts):
    if not parts:
        return ""
    return ", ".join("%s=%s" % kv for rdn in parts for kv in rdn)


def render_text(results: list, show_chain: bool = False) -> str:
    lines = ["TLS Certificate Watchdog Report", "=" * 40, ""]
    for r in results:
        status = "OK" if r["ok"] else "ISSUES FOUND"
        lines.append(f"{r['host']}:{r['port']}  [{status}]")
        if "days_left" in r:
            lines.append(f"  Expires: {r['expires']}  ({r['days_left']} days left)")
        if "protocol" in r:
            lines.append(f"  Protocol: {r['protocol']}   Cipher: {r.get('cipher', '?')}"
                         + (f"   (STARTTLS {r['starttls']})" if r.get("starttls") else ""))
        if r.get("protocols"):
            lines.append("  Accepts: " + ", ".join(
                f"{v} {'yes' if ok else ('no' if ok is False else 'untested')}" for v, ok in r["protocols"].items()))
        if r.get("key"):
            k = r["key"]
            lines.append(f"  Key: {k['type']} {k['bits'] or '?'} bits" + (f" ({k['curve']})" if k.get("curve") else ""))
        o = r.get("ocsp")
        if o and (o.get("urls") or o.get("must_staple")):
            lines.append("  OCSP: " + (o["urls"][0] if o.get("urls") else "no responder URL")
                         + ("   must-staple" if o.get("must_staple") else "")
                         + (f"   status: {o['status']}" if o.get("status") else ""))
        if show_chain:
            if r.get("chain"):
                lines.append("  Chain sent by the server:")
                for i, c in enumerate(r["chain"]):
                    lines.append(f"    {i}: {c['subject'] or '?'}  <- {c['issuer'] or '?'}  (expires {c['not_after'] or '?'})")
            else:
                lines.append("  Chain: not available (needs Python 3.13+ or the handshake failed)")
        for f in r["findings"]:
            lines.append(f"  [{f['severity']}] {f['message']}")
        lines.append("")
    n_bad = sum(1 for r in results if not r["ok"])
    lines.append(f"Summary: {n_bad}/{len(results)} host(s) with HIGH-severity findings.")
    return "\n".join(lines)


def webhook_payload(results: list, gate: tuple) -> dict:
    """Slack/Discord/generic JSON body: `text` (Slack, Mattermost), `content` (Discord) and the findings."""
    hits = [(r, f) for r in results for f in r["findings"] if f["severity"] in gate]
    lines = ["tls-cert-watchdog: %d finding(s) on %d host(s)" % (len(hits), len({r["host"] + ":" + str(r["port"]) for r, _ in hits}))]
    lines += ["[%s] %s:%s %s" % (f["severity"], r["host"], r["port"], f["message"]) for r, f in hits]
    text = "\n".join(lines)[:1900]
    return {"text": text, "content": text,
            "findings": [{"host": r["host"], "port": r["port"], "severity": f["severity"], "message": f["message"]}
                         for r, f in hits]}


def send_webhook(url: str, payload: dict, timeout: float):
    """POST the payload as JSON; returns an error string or None."""
    if not url.lower().startswith(("http://", "https://")):
        return "webhook URL must start with http:// or https://"
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json",
                                                                       "User-Agent": "tls-cert-watchdog/" + __version__})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
    except Exception as e:
        return "webhook failed: %s" % e
    return None


def parse_target(spec: str, starttls=None):
    """[scheme://]host[:port] -> (host, port, starttls protocol or "")."""
    spec = spec.strip()
    scheme = None
    if "://" in spec:
        scheme, spec = spec.split("://", 1)
        scheme = scheme.lower()
        if scheme not in SCHEMES:
            raise ValueError("unknown scheme %s:// (use %s)" % (scheme, ", ".join(sorted(SCHEMES))))
        spec = spec.rstrip("/")
    host, port = parse_host(spec, SCHEMES[scheme][1] if scheme else 443)
    if starttls is not None:
        proto = "" if starttls == "none" else starttls
    elif scheme:
        proto = SCHEMES[scheme][0]
    else:
        proto = STARTTLS_PORTS.get(port, "")
    return host, port, proto


def parse_host(spec: str, default_port: int = 443):
    """host, host:port, [v6addr], [v6addr]:port, or a bare IPv6 address."""
    spec = spec.strip()
    if spec.startswith("["):
        host, _, rest = spec[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if spec.count(":") == 1:
        host, port = spec.rsplit(":", 1)
        return host, int(port)
    return spec, default_port


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": True,
    "unreachable_exit": 1,  # an unreachable host is a HIGH finding, so exit 1 (documented, no legacy line)
    "fail_on_aliases": {},
    "legacy_flags": [],
    "no_fail_on": None,
}

EXAMPLES = """\
Examples:
  $ tls-cert-watchdog example.com example.org:8443
  $ tls-cert-watchdog --warn-days 21 --json example.com
  $ tls-cert-watchdog --starttls smtp mail.example.com:25
  $ tls-cert-watchdog --file hosts.txt --fail-on medium --timeout 5

Exit codes:
  0  no finding at or above --fail-on
  1  at least one finding at or above --fail-on; an unreachable host is a
     HIGH finding, so it exits 1 (this stays, no legacy line is printed)
  2  usage or input error (bad arguments, unreadable --file, bad host)
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog="tls-cert-watchdog",
        description="Check TLS certificates and server configuration for expiry and weak settings.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("hosts", nargs="*",
                     help="[scheme://]host[:port] to check (schemes: smtp, submission, imap, pop3, ftp, postgres, https)")
    tgt.add_argument("--file", metavar="FILE", help="file with one [scheme://]host[:port] per line")
    tgt.add_argument("--starttls", choices=["smtp", "imap", "pop3", "ftp", "postgres", "none"],
                     help="force a STARTTLS protocol for every target (default: from the scheme or well-known port)")
    chk = ap.add_argument_group("Checks")
    chk.add_argument("--warn-days", type=int, default=14, metavar="DAYS",
                     help="HIGH-severity threshold for days until expiry (default 14)")
    chk.add_argument("--no-protocol-scan", action="store_true",
                     help="don't try each TLS version separately (one handshake per host instead of five)")
    chk.add_argument("--ocsp", action="store_true",
                     help="ask the certificate's OCSP responder whether it is revoked (needs the server's chain: "
                          "Python 3.13+)")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    out.add_argument("--chain", action="store_true",
                     help="list every certificate the server sent (subject, issuer, expiry) in the text report "
                          "(Python 3.13+)")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "high", what="a finding",
                       extra="HIGH = expired or expiring within --warn-days, untrusted or mismatched, weak "
                             "cipher, signature or key, a legacy protocol (not on STARTTLS), or a host that "
                             "cannot be reached.")
    fail.add_argument("--webhook", metavar="URL",
                      help="POST a JSON summary (Slack/Discord/Mattermost compatible) to URL when there are "
                           "findings at or above --fail-on (not sent with --fail-on never)")
    net = ap.add_argument_group("Network")
    errant_add_timeout(net, 10, what="each connection (and the webhook request)")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Entry point. Any unexpected exception is a runtime error (exit 3), never a bare traceback exit 1."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as exc:  # SystemExit (argparse usage errors, exit 2) is not an Exception
        return errant_unexpected("tls-cert-watchdog", exc)


def _main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    specs = list(args.hosts)
    if args.file:
        try:
            with open(args.file) as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        specs.append(line)
        except (OSError, UnicodeDecodeError) as e:
            ap.fail("cannot read --file %s: %s" % (args.file, e), "check the path and its permissions")

    if not specs:
        ap.fail("no hosts given", "pass host names as arguments or list them in --file")

    try:
        parsed = [parse_target(s, args.starttls) for s in specs]
    except ValueError as e:
        ap.fail("bad [scheme://]host[:port]: %s" % e, "write targets like example.com, example.com:8443 or smtp://mail.example.com")
    results = [check_host(h, p, args.warn_days, args.timeout, st, not args.no_protocol_scan, args.ocsp) for h, p, st in parsed]

    fail_on = errant_fail_on(args.fail_on)
    gate = {"high": ("HIGH",), "medium": ("HIGH", "MEDIUM"), "low": ("HIGH", "MEDIUM", "LOW"), "never": ()}[fail_on]
    hit = any(f["severity"] in gate for r in results for f in r["findings"])
    code = 1 if hit else 0
    if args.quiet:
        pass
    elif args.json:
        print(json.dumps({"schema_version": 1, "tool": "tls-cert-watchdog", "version": __version__,
                          "exit_code": code, "results": results}, indent=2))
    else:
        print(render_text(results, args.chain))

    if args.webhook and hit:
        err = send_webhook(args.webhook, webhook_payload(results, gate), args.timeout)
        if err:
            errant_error("tls-cert-watchdog", err, "check the URL and that the receiver is reachable; the exit code is unchanged")
    return code


if __name__ == "__main__":
    sys.exit(main())
