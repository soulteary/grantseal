"""Cross-check Grantseal signatures with Python 3 and OpenSSL >= 3.5 on PATH.

Run 'python3 pkg/license/testdata/v3/verify.py' from the repository root.
Pass --live to also build the CLI and test fresh v3 files in both directions.
OpenSSL handles the cryptographic components. This script frames the composite
and a subset of canonical claims independently of Go. It is a test, not an issuer.
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


# SubjectPublicKeyInfo headers for these fixed sizes (RFC 8410, RFC 9881).
# The final 00 is the BIT STRING unused-bits count.
SPKI = {
    "Ed25519": "302a300506032b6570032100",
    "ML-DSA-44": "30820532300b06096086480165030403110382052100",
    "ML-DSA-65": "308207b2300b0609608648016503040312038207a100",
    "ML-DSA-87": "30820a32300b060960864801650304031303820a2100",
}
HYBRID = "MLDSA65-Ed25519-SHA512"
LABEL = "COMPSIG-MLDSA65-Ed25519-SHA512"
CASES = {
    "ed25519": "Ed25519",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "hybrid": HYBRID,
}


def encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode(text):
    raw = base64.b64decode(text, altchars=b"-_", validate=True)
    if encode(raw) != text:
        raise ValueError("noncanonical padded Base64URL")
    return raw


def representative(message):
    # RFC 10073, OID 1.3.6.1.5.5.7.6.48, empty application context.
    return (b"CompositeAlgorithmSignatures2025" + LABEL.encode("ascii")
            + b"\0" + hashlib.sha512(message).digest())


def verify_component(directory, algorithm, key, message, signature, context=None):
    (directory / "public.der").write_bytes(bytes.fromhex(SPKI[algorithm]) + key)
    (directory / "input").write_bytes(message)
    (directory / "signature").write_bytes(signature)
    args = [
        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
        "-keyform", "DER", "-inkey", "public.der", "-in", "input",
        "-sigfile", "signature",
    ]
    if context is not None:
        args.extend(["-pkeyopt", "context-string:" + context])
    subprocess.run(args, cwd=directory, check=True, stdout=subprocess.DEVNULL)


def check(directory, env, algorithm, purpose, kid, public_key, expected=None):
    version = 2 if algorithm == "Ed25519" else 3
    if env["algorithm"] != algorithm or env["key_id"] != kid:
        raise ValueError("unexpected algorithm or key ID")

    raw = decode(env["payload"])
    # These fixtures use integers, UTF-8 strings and no U+2028/U+2029.
    claims = json.loads(raw)
    canonical = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if (raw != canonical.encode("utf-8")
            or claims["key_id"] != kid or claims["schema_version"] != 2):
        raise ValueError("nonmatching canonical claims")

    prefix = f"grantseal/{purpose}/v{version}\0"
    if version == 2:
        public = decode(public_key)
        sig = decode(env["signature"])
    else:
        if env["protocol_version"] != 3 or env["purpose"] != purpose:
            raise ValueError("unexpected v3 header")
        tag, suite, encoded = public_key.split(":")
        if tag != "grantseal-public-v3" or suite != algorithm:
            raise ValueError("unexpected public key type")
        public = decode(encoded)
        single, = env["signatures"]
        sig = decode(single)
        prefix += f"{algorithm}\0{kid}\0"

    message = prefix.encode("ascii") + raw
    if expected is not None and (canonical != expected["canonical_utf8"]
                                 or message != decode(expected["signing_input_b64url"])):
        raise ValueError("unexpected fixture claims or signing input")
    if algorithm != HYBRID:
        verify_component(directory, algorithm, public, message, sig)
        return claims

    if len(public) != 1984 or len(sig) != 3373:
        raise ValueError("incomplete composite")
    rep = representative(message)
    verify_component(directory, "ML-DSA-65", public[:1952], rep, sig[:3309], LABEL)
    verify_component(directory, "Ed25519", public[1952:], rep, sig[3309:])
    return claims


def check_vectors(directory):
    for name, alg in CASES.items():
        path = Path(__file__).with_name(name + ".json")
        vector = json.loads(path.read_text(encoding="utf-8"))
        version = 2 if alg == "Ed25519" else 3
        if vector["algorithm"] != alg or vector["protocol_version"] != version:
            raise ValueError("unexpected fixture algorithm or version")
        for kind in ("license", "revocation"):
            doc = vector[kind]
            check(directory, doc["envelope"], alg, kind, vector["key_id"],
                  vector["public_key"], expected=doc)
            print(f"OK  {alg}  {kind}")


def generate_key(directory, algorithm):
    # Never return the private key to Python or pass private material in argv.
    key = algorithm + ".pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, "-out", key],
                   cwd=directory, check=True, stdout=subprocess.DEVNULL)
    der = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                                  cwd=directory)
    header = bytes.fromhex(SPKI[algorithm])
    if not der.startswith(header):
        raise ValueError("unexpected OpenSSL public key encoding")
    return der[len(header):]


def sign_component(directory, algorithm, message, context=None):
    # Older OpenSSL versions require a seekable file for one-shot signing.
    (directory / "message").write_bytes(message)
    args = ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", algorithm + ".pem",
            "-in", "message"]
    if context is not None:
        args.extend(["-pkeyopt", "context-string:" + context])
    return subprocess.check_output(args, cwd=directory)


def openssl_document(algorithm, purpose, claims):
    """Return public data only, with fresh keys for each signature purpose."""
    key_id = claims["key_id"]
    raw = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    message = f"grantseal/{purpose}/v3\0{algorithm}\0{key_id}\0".encode("ascii") + raw
    env = dict(protocol_version=3, algorithm=algorithm, purpose=purpose,
               key_id=key_id, payload=encode(raw))
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        pq = "ML-DSA-65" if algorithm == HYBRID else algorithm
        public = generate_key(directory, pq)
        input_bytes = representative(message) if algorithm == HYBRID else message
        sig = sign_component(directory, pq, input_bytes, LABEL if algorithm == HYBRID else None)
        wrong = sign_component(directory, pq, input_bytes, "wrong-context")
        # For the wrong-context case the message and Ed25519 signature stay
        # valid. This specifically exercises the ML-DSA context binding.
        ed = b""
        if algorithm == HYBRID:
            public += generate_key(directory, "Ed25519")
            ed = sign_component(directory, "Ed25519", input_bytes)
    invalid = {
        "wrong ML-DSA context": wrong + ed,
        "altered ML-DSA": bytes([sig[0] ^ 1]) + sig[1:] + ed,
    }
    if algorithm == HYBRID:
        invalid.update({
            "altered Ed25519": sig + bytes([ed[0] ^ 1]) + ed[1:],
            "missing Ed25519": sig,
            "missing ML-DSA": ed,
            "reversed components": ed + sig,
        })
    env["signatures"] = [encode(sig + ed)]
    return f"grantseal-public-v3:{algorithm}:{encode(public)}", env, invalid


def check_openssl_issuer(tool, work, algorithm):
    # Create new claims in Python, without using the Go issuer or fixture bytes.
    now = datetime.now(timezone.utc)
    common = dict(schema_version=2, issued_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                  expires_at=(now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    claims = dict(common, key_id="issuer", product_id="test-app", license_id="order-1",
                  customer_id="example", customer_name="示例 & <test>", serial_number="TEST-1",
                  edition="professional", license_type="subscription", grace_period_days=0,
                  device_binding={"mode": "none"}, version_constraint={})
    listing = dict(common, key_id="revoker", list_id="orders", sequence=7,
                   revoked_license_ids=[claims["license_id"]])
    pub, order, bad_order = openssl_document(algorithm, "license", claims)
    rev_pub, rev, bad_rev = openssl_document(algorithm, "revocation", listing)
    (work / "issuer.pub").write_text(pub, encoding="ascii")
    (work / "revoker.pub").write_text(rev_pub, encoding="ascii")
    policy = "require-hybrid" if algorithm == HYBRID else "require-post-quantum"

    def verify(label, expected, license_doc, revocation_doc=None):
        (work / "order.lic").write_text(json.dumps(license_doc), encoding="ascii")
        args = [tool, "verify", "-json", "-license", "order.lic", "-product", "test-app",
                "-pubkey", "issuer=issuer.pub", "-policy", policy]
        if revocation_doc is not None:
            (work / "list.rev").write_text(json.dumps(revocation_doc), encoding="ascii")
            args.extend(["-pubkey", "revoker=revoker.pub", "-revocation", "list.rev",
                         "-revocation-list-id", "orders", "-min-revocation-sequence", "7"])
        result = subprocess.run(args, cwd=work, capture_output=True)
        response = json.loads(result.stdout)
        valid = expected == "LICENSE_OK"
        if (result.returncode != (0 if valid else 1) or response.get("code") != expected
                or response.get("status") != ("valid" if valid else "invalid")):
            raise ValueError(f"{algorithm} {label}: expected {expected}, got {response.get('code')}")
        if valid and (response.get("protocol_version") != 3 or response.get("algorithm") != algorithm
                      or response.get("license_id") != claims["license_id"]):
            raise ValueError(f"{algorithm}: unexpected authenticated identity")

    verify("license", "LICENSE_OK", order)
    verify("revocation", "LICENSE_REVOKED", order, rev)
    for label, signature in bad_order.items():
        verify("license " + label, "LICENSE_SIGNATURE_INVALID", dict(order, signatures=[encode(signature)]))
    for label, signature in bad_rev.items():
        verify("revocation " + label, "LICENSE_SIGNATURE_INVALID", order, dict(rev, signatures=[encode(signature)]))
    print(f"OK  {algorithm}  OpenSSL to Go license and revocation, "
          f"{len(bad_order) + len(bad_rev)} rejected signatures")


def check_live(directory):
    root = Path(__file__).resolve().parents[4]
    tool = directory / ("license-tool.exe" if sys.platform == "win32" else "license-tool")
    subprocess.run(["go", "build", "-o", tool, "./cmd/license-tool"], cwd=root, check=True)
    for name, alg in CASES.items():
        if alg == "Ed25519":
            continue
        work = directory / name
        work.mkdir()

        def run(command, *args):
            subprocess.run([tool, command, "-algorithm", name, *args], cwd=work,
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Use the public example order. Never copy a private seed into a fixture.
        run("keygen", "-key-id", "k1", "-out-dir", ".")
        public = (work / "k1-public.key").read_text(encoding="ascii").rstrip("\r\n")
        key = work / "k1-private.key"
        run("issue", "-config", root / "examples/issue-config.json", "-key", key,
            "-out", "order.lic")
        order = json.loads((work / "order.lic").read_bytes())
        claims = check(work, order, alg, "license", "k1", public)
        run("revoke-list", "-key", key, "-key-id", "k1", "-list-id", "test",
            "-sequence", "1", "-ttl", "24h", "-ids", claims["license_id"], "-out", "list.rev")
        key.unlink()
        rev = json.loads((work / "list.rev").read_bytes())
        listing = check(work, rev, alg, "revocation", "k1", public)
        if listing["revoked_license_ids"] != [claims["license_id"]]:
            raise ValueError("revocation list does not match the signed license")
        print(f"OK  {alg}  live license and revocation")
        check_openssl_issuer(tool, work, alg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also verify fresh v3 files in both directions")
    options = parser.parse_args()
    subprocess.run(["openssl", "version"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve()
        check_vectors(directory)
        if options.live:
            check_live(directory)
