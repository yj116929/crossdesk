#!/usr/bin/env python3
"""Create and trust a PerchDesk-only local code-signing identity."""

from __future__ import annotations

import argparse
import hashlib
import re
import secrets
import ssl
import subprocess
import tempfile
from pathlib import Path


IDENTITY_NAME = "PerchDesk Local Developer"
IDENTITY_PATTERN = re.compile(r'^\s*\d+\) ([0-9A-F]{40}) "PerchDesk Local Developer"', re.M)


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode:
        message = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(message or f"{command[0]} failed")
    return result


def identity_fingerprint(keychain: str, *, valid_only: bool) -> str | None:
    command = ["security", "find-identity", "-p", "codesigning"]
    if valid_only:
        command.append("-v")
    fingerprints = set(IDENTITY_PATTERN.findall(run([*command, keychain]).stdout))
    if len(fingerprints) > 1:
        raise RuntimeError(f"Multiple {IDENTITY_NAME} identities found in {keychain}")
    return next(iter(fingerprints), None)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fingerprint", action="store_true",
                        help="Find an existing trusted identity without changing the keychain")
    args = parser.parse_args()
    keychain = run(["security", "login-keychain"]).stdout.strip().strip('"')
    if not keychain:
        raise RuntimeError("Could not locate the login keychain")

    existing = identity_fingerprint(keychain, valid_only=True)
    if args.fingerprint:
        if not existing:
            raise RuntimeError("No trusted local signing identity. Run this script once without --fingerprint.")
        print(existing)
        return
    if existing:
        print(f"Found {IDENTITY_NAME} in the login keychain")
        return

    untrusted = identity_fingerprint(keychain, valid_only=False)
    with tempfile.TemporaryDirectory(prefix="perchdesk-signing-") as directory:
        certificate = Path(directory) / "certificate.pem"
        if untrusted:
            output = run(["security", "find-certificate", "-a", "-c",
                          IDENTITY_NAME, "-p", keychain]).stdout
            for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                                  output, flags=re.S):
                fingerprint = hashlib.sha1(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
                if fingerprint == untrusted:
                    certificate.write_text(pem + "\n")
                    break
            else:
                raise RuntimeError("Could not recover the existing local signing certificate")
        else:
            create_identity(certificate, keychain)

        print("Trust is scoped to code signing and may show a macOS confirmation", flush=True)
        run([
            "security", "add-trusted-cert", "-r", "trustRoot", "-p", "codeSign",
            "-k", keychain, str(certificate),
        ])

    if not identity_fingerprint(keychain, valid_only=True):
        raise RuntimeError("macOS did not register the local code-signing identity")
    print(f"PerchDesk local signing identity is ready in {keychain}")


def create_identity(certificate: Path, keychain: str) -> None:
    private_key = certificate.with_name("private-key.pem")
    identity_file = certificate.with_name("identity.p12")
    password = secrets.token_urlsafe(32)
    run([
        "openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
        "-days", "3650", "-keyout", str(private_key), "-out", str(certificate),
        "-subj", f"/CN={IDENTITY_NAME}",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
        "-addext", "extendedKeyUsage=codeSigning",
    ])
    run([
        "openssl", "pkcs12", "-export", "-keypbe", "PBE-SHA1-3DES",
        "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-inkey", str(private_key),
        "-in", str(certificate), "-name", IDENTITY_NAME, "-out", str(identity_file),
        "-passout", f"pass:{password}",
    ])
    run([
        "security", "import", str(identity_file), "-k", keychain, "-P", password,
        "-T", "/usr/bin/codesign", "-x",
    ])
    print("Imported the PerchDesk signing identity into the login keychain", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        raise SystemExit(f"PerchDesk signing setup failed: {error}")
