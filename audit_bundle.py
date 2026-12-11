"""Audit the CA bundle the Chargebee Python SDK verifies TLS against.

    python audit_bundle.py                 # counts only, no network
    python audit_bundle.py --live          # also handshake against a host list
    python audit_bundle.py --bundle FILE   # audit a specific file
"""

import argparse
import datetime
import os
import re
import socket
import ssl
import subprocess

import certifi

HOSTS = [
    "www.chargebee.com", "github.com", "www.google.com", "stripe.com",
    "www.cloudflare.com", "www.digitalocean.com", "www.heroku.com",
    "www.twilio.com", "www.sendgrid.com", "slack.com", "www.atlassian.com",
    "www.salesforce.com", "www.shopify.com", "www.zoom.us", "www.dropbox.com",
    "vercel.com", "supabase.com", "www.mongodb.com", "www.datadoghq.com",
    "www.fastly.com", "www.akamai.com", "www.letsencrypt.org",
    "www.globalsign.com", "www.digicert.com", "www.quovadisglobal.com",
    "www.buypass.com", "www.actalis.com",
]


def default_bundle():
    import chargebee
    from chargebee import main

    holder = getattr(main, "Chargebee", None) or main.ChargeBee
    return holder.ca_cert_path


def split(path):
    data = open(path, encoding="utf-8", errors="ignore").read()
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S)


def openssl(pem, *args):
    result = subprocess.run(["openssl", "x509", "-noout", *args], input=pem.encode(), capture_output=True)
    return result.stdout.decode() if result.returncode == 0 else ""


def expired_count(certs):
    now = datetime.datetime.utcnow()
    expired = 0
    for pem in certs:
        match = re.search(r"notAfter=(.*)", openssl(pem, "-enddate"))
        if not match:
            continue
        try:
            end = datetime.datetime.strptime(match.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            continue
        if end < now:
            expired += 1
    return expired


def fingerprints(certs):
    out = set()
    for pem in certs:
        match = re.search(r"Fingerprint=([0-9A-F:]+)", openssl(pem, "-fingerprint", "-sha256"))
        if match:
            out.add(match.group(1))
    return out


def handshake(host, cafile=None):
    context = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((host, 443), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=host):
                return "ok"
    except Exception as exc:  # noqa: BLE001 - the failure kind is the point
        return type(exc).__name__


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle")
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()

    path = args.bundle or default_bundle()
    certs = split(path)
    missing = fingerprints(split(certifi.where())) - fingerprints(certs)

    print("bundle: {}".format(path))
    print("certificates: {}".format(len(certs)))
    print("expired: {}".format(expired_count(certs)))
    print("certifi roots missing from it: {}".format(len(missing)))

    if args.live:
        failing = [h for h in HOSTS if handshake(h) == "ok" and handshake(h, path) != "ok"]
        print("hosts that fail with this bundle and pass with the system store: {} of {}".format(
            len(failing), len(HOSTS)))
        for host in failing:
            print("  {}".format(host))


if __name__ == "__main__":
    main()
