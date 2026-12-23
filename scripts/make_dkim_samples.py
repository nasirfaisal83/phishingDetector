"""Regenerate the DKIM-signed synthetic samples and their test public key.

    cd backend && uv run python ../scripts/make_dkim_samples.py

Each run makes a fresh throwaway RSA key with openssl, signs the samples, writes the PUBLIC key
to samples/dkim-test-keys.json and discards the private key. No private key is ever stored.

The domains are reserved test names (RFC 2606), so no real DNS has these keys. The scanner finds
them only when DKIM_TEST_KEYS_FILE points at the JSON file (local Compose does this; AWS does not).
"""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
from pathlib import Path

import dkim

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
SELECTOR = b"demo2026"

HEADERS = [b"from", b"to", b"subject", b"date", b"message-id", b"mime-version", b"content-type"]

MESSAGE = """From: Northwind Bank <alerts@{from_domain}>
To: Customer <customer@example.com>
Subject: Your November statement is ready
Date: Tue, 01 Dec 2026 09:00:00 +0000
Message-ID: <statement-2026-11@{from_domain}>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello,

Your November statement is now available in online banking:
https://www.northwindbank.example/statements

Our help pages are at https://help.northwindbank.example

Northwind Bank (synthetic sample for testing)
"""


def make_key(workdir: Path) -> tuple[bytes, str]:
    private = workdir / "key.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(private), "2048"], check=True, capture_output=True)  # noqa: S603,S607
    der = subprocess.run(  # noqa: S603
        ["openssl", "rsa", "-in", str(private), "-pubout", "-outform", "DER"],  # noqa: S607
        check=True,
        capture_output=True,
    ).stdout
    return private.read_bytes(), "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode("ascii")


def sign(message: bytes, domain: bytes, private_key: bytes) -> bytes:
    signature = dkim.sign(
        message,
        SELECTOR,
        domain,
        private_key,
        canonicalize=(b"relaxed", b"relaxed"),
        include_headers=HEADERS,
        linesep=b"\n",
    )
    return signature + message


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        private_key, record = make_key(Path(tmp))
        bank = MESSAGE.format(from_domain="northwindbank.example").encode()

        verified = sign(bank, b"northwindbank.example", private_key)
        (SAMPLES / "verified.eml").write_bytes(verified)

        # Changed after signing: one word in the body. The signature no longer verifies.
        tampered = verified.replace(b"Our help pages are at", b"Our new help pages are at")
        assert tampered != verified
        (SAMPLES / "verified-tampered.eml").write_bytes(tampered)

        (SAMPLES / "verified-unsigned.eml").write_bytes(bank)

        # Valid signature, but from a different domain than the From address.
        (SAMPLES / "verified-unaligned.eml").write_bytes(sign(bank, b"mailer.example", private_key))

    keys = {
        "_comment": "PUBLIC test keys for the synthetic DKIM samples. Regenerate with scripts/make_dkim_samples.py.",
        "demo2026._domainkey.northwindbank.example": record,
        "demo2026._domainkey.mailer.example": record,
    }
    (SAMPLES / "dkim-test-keys.json").write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
    print("wrote verified*.eml samples and dkim-test-keys.json")


if __name__ == "__main__":
    main()
