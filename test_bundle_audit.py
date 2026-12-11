"""What the CA bundle in chargebee's package actually contains.

Runs against an installed chargebee, patched or not:

    pip install chargebee==2.60.1 pytest
    pytest -q test_bundle_audit.py
"""

import os
import socket

import certifi
import pytest

import audit_bundle as audit


def bundle_path():
    import chargebee

    package = os.path.dirname(chargebee.__file__)
    return os.path.join(package, "ssl", "ca-certs.crt")


@pytest.fixture(scope="module")
def bundle():
    return audit.split(bundle_path())


def test_the_sdk_ships_its_own_ca_bundle():
    assert os.path.exists(bundle_path())


def test_the_bundle_is_large(bundle):
    assert len(bundle) > 100


def test_the_bundle_ships_expired_trust_anchors(bundle):
    """A frozen file cannot drop anchors that have since expired."""
    assert audit.expired_count(bundle) >= 1


def test_the_bundle_is_missing_roots_certifi_trusts(bundle):
    missing = audit.fingerprints(audit.split(certifi.where())) - audit.fingerprints(bundle)
    assert len(missing) >= 1


def _online():
    try:
        with socket.create_connection(("github.com", 443), timeout=5):
            return True
    except OSError:
        return False


@pytest.mark.skipif(not _online(), reason="needs network")
def test_live_hosts_that_fail_with_the_bundle():
    failing = [h for h in audit.HOSTS if audit.handshake(h) == "ok" and audit.handshake(h, bundle_path()) != "ok"]
    assert failing, "expected at least one public host the bundled store cannot verify"
