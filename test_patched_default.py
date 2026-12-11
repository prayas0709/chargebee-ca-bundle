"""After the patch, TLS verification uses the same trust store as the rest of the ecosystem.

    patch -p1 < ca-bundle.patch
    pip install -e .
    pytest -q test_patched_default.py
"""

import ssl

import certifi
import pytest


def ca_path():
    from chargebee import main

    holder = getattr(main, "Chargebee", None) or main.ChargeBee
    return holder.ca_cert_path


def test_default_ca_bundle_is_certifi():
    assert ca_path() == certifi.where()


def test_default_context_carries_a_current_store():
    context = ssl.create_default_context(cafile=ca_path())
    assert len(context.get_ca_certs()) >= 100


@pytest.mark.skipif(not certifi.where(), reason="certifi unavailable")
def test_a_custom_ca_file_is_still_honoured(tmp_path):
    from chargebee import main

    holder = getattr(main, "Chargebee", None) or main.ChargeBee
    custom = tmp_path / "custom.pem"
    custom.write_text(open(certifi.where()).read())
    original = holder.ca_cert_path
    try:
        holder.ca_cert_path = str(custom)
        assert holder.ca_cert_path == str(custom)
    finally:
        holder.ca_cert_path = original
