# chargebee-python verifies TLS against a frozen CA file: 64 of its anchors have expired and 101 roots certifi trusts are missing

A reproducible defect in the Chargebee Python SDK (3.33.0 on PyPI and `master`, and still in 2.60.1), with a fix and tests.

## The gap

The SDK does not use the platform trust store. It builds its TLS context from a CA file shipped inside the package:

```py
# chargebee/main.py
verify_ca_certs: bool = True
ca_cert_path = os.path.join(os.path.dirname(__file__), "ssl", "ca-certs.crt")

# chargebee/http_request.py
if Chargebee.verify_ca_certs:
    ctx = ssl.create_default_context(cafile=Chargebee.ca_cert_path)
    request_args["verify"] = ctx
```

`ssl.create_default_context(cafile=...)` trusts **only** the certificates in that file. So what the SDK trusts is whatever was in the package when it was built, and it never changes until a release replaces the file.

In the current release (3.33.0, and `master` at the time of writing) that file holds 138 certificates, **64 of which have expired** (the oldest expired in 2013, and the newest certificate in the file was issued in 2021), and it is missing **101 of the 113 roots that certifi 2026.11.20 ships**. The consequence is a verification failure on any host chained to a root the snapshot does not have. Against the SDK's own code path (`ssl.create_default_context(cafile=...)`), 12 of 27 well-known hosts fail the handshake that the system store accepts:

```
github.com                 SSLCertVerificationError
stripe.com                 SSLCertVerificationError
www.heroku.com             SSLCertVerificationError
slack.com                  SSLCertVerificationError
www.dropbox.com            SSLCertVerificationError
vercel.com                 SSLCertVerificationError
supabase.com               SSLCertVerificationError
www.akamai.com             SSLCertVerificationError
www.letsencrypt.org        SSLCertVerificationError
www.quovadisglobal.com     SSLCertVerificationError
www.buypass.com            SSLCertVerificationError
www.actalis.com            SSLCertVerificationError
```

github.com is the clearest case: its chain ends at *Sectigo Public Server Authentication Root E46*, issued in 2021 and absent from the bundle, so the handshake ends in `unable to get local issuer certificate`.

For a merchant this shows up two ways. Behind a TLS-inspecting proxy the SDK ignores the corporate CA entirely, because the file replaces the system store instead of adding to it. And when a certificate authority rotates, the only escape hatch the SDK offers is `verify_ca_certs = False`, which turns verification off rather than trusting the current store.

This is the same failure the repository's own issues describe: #60 (`CERTIFICATE_VERIFY_FAILED`, February 2024, still open) and #114 ("should not bundle its own certificates", February 2026, still open).

## Evidence

`audit_bundle.py` reads the bundle the installed package points at and reports what is in it:

```
$ python audit_bundle.py
bundle: .../chargebee/ssl/ca-certs.crt
certificates: 138
expired: 64
certifi roots missing from it: 101
```

`--live` adds the handshake comparison above. Numbers are from the 3.33.0 wheel published on PyPI, and the file on `master` is byte-identical (218,590 bytes, same counts). Every count here is measured against certifi 2026.11.20; the missing-roots figure moves with each certifi release, and ran from 105 to 117 across the releases of the past year. The older 2.60.1 wheel still served to Python 3.10 has the same defect: 139 certificates, 64 expired, and the same 101 roots missing.

## The fix

`ca-bundle.patch` applies to `master` and does two things: default `ca_cert_path` to `certifi.where()`, falling back to the bundled file when certifi is not installed (air-gapped builds), and add `certifi` to `setup.py`'s `requires` so the dependency is explicit rather than inherited from `httpx`.

```diff
--- a/chargebee/main.py
+++ b/chargebee/main.py
+try:
+    import certifi
+    _DEFAULT_CA_BUNDLE = certifi.where()
+except ImportError:  # pragma: no cover - air-gapped installs without certifi
+    _DEFAULT_CA_BUNDLE = os.path.join(os.path.dirname(__file__), "ssl", "ca-certs.crt")
+
     verify_ca_certs: bool = True
-    ca_cert_path = os.path.join(os.path.dirname(__file__), "ssl", "ca-certs.crt")
+    ca_cert_path = _DEFAULT_CA_BUNDLE
```

`ca_cert_path` stays a public attribute, so anyone who deliberately pins a private CA keeps working by setting it.

## Tests

Two files, eight tests, no credentials:

- `test_bundle_audit.py` describes what ships today: the package contains a CA file, it holds expired anchors, it is missing roots certifi trusts, and (network) at least one public host fails against it while the system store accepts it.
- `test_patched_default.py` describes the fixed state: the default path is certifi's, the context it builds carries a current store, and setting a custom CA file is still honoured.

```
$ pytest -q test_bundle_audit.py test_patched_default.py     # before the patch
1 failed, 7 passed

$ pytest -q test_bundle_audit.py test_patched_default.py     # after the patch
8 passed
```

## Limits

- The audit and the eight tests were run on Python 3.11.18 against the 3.33.0 wheel from PyPI, and against `master` at `fd0b809` ("Releasing v3.33.0"), which carries a byte-identical bundle. Before the patch: 1 failed, 7 passed. After the patch: 8 passed, and `audit_bundle.py` then reads certifi's store (113 certificates, 0 expired, 0 missing).
- `ca-bundle.patch` targets `master`'s `main.py`, where the SDK is a dataclass on `httpx`. 2.60.1 has a different shape (a `ChargeBee` class on `requests`), so the patch needs manual adaptation there; the 1 failed, 7 passed result does reproduce on 2.60.1.
- The host list is 27 public sites, not a survey. It shows the trust store is behind, not that any specific Chargebee endpoint fails today: `www.chargebee.com` verifies with both stores.
- I did not test the TLS-inspection proxy case against a real proxy; the claim there rests on `cafile=` replacing the system store, which is the documented behaviour of `ssl.create_default_context`.
- No Chargebee account or API key was used, and nothing was sent to their API.

## Reproduce

```
# Python 3.11: 3.33.0 declares python_requires >= 3.11
pip install chargebee==3.33.0 pytest
python audit_bundle.py --live
pytest -q test_bundle_audit.py test_patched_default.py     # 1 failed, 7 passed

git clone https://github.com/chargebee/chargebee-python
cd chargebee-python && patch -p1 < ../ca-bundle.patch
pip install -e .
cd .. && pytest -q test_bundle_audit.py test_patched_default.py   # 8 passed
```

## License

MIT, Copyright (c) 2026 Prayas Mohanty. The patch targets the Chargebee Python SDK, which is Chargebee's own MIT-licensed code (`Copyright (c) 2011-2026 ChargeBee, Inc.`); the README, patch and tests here are new work and the SDK's notice is unchanged.
