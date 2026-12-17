"""Cross-check Grantseal signatures with Python 3 and OpenSSL >= 3.5 on PATH.

Run 'python3 pkg/license/testdata/v3/verify.py' from the repository root.
Pass --live to also build the CLI and verify its freshly issued v3 documents.
Only signatures and encodings are tested. Application policy, replay state
and the verification clock are outside this test.
"""

import argparse
import base64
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
CASES = {
    "ed25519": "Ed25519",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "hybrid": HYBRID,
}


def decode(text):
    raw = base64.b64decode(text, altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(raw).decode("ascii") != text:
        raise ValueError("noncanonical padded Base64URL")
    return raw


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

    # RFC 10073, OID 1.3.6.1.5.5.7.6.48. The application context is empty.
    if len(public) != 1984 or len(sig) != 3373:
        raise ValueError("incomplete composite")
    label = "COMPSIG-MLDSA65-Ed25519-SHA512"
    rep = (b"CompositeAlgorithmSignatures2025" + label.encode("ascii")
           + b"\0" + hashlib.sha512(message).digest())
    verify_component(directory, "ML-DSA-65", public[:1952], rep, sig[:3309], label)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also verify fresh CLI output")
    options = parser.parse_args()
    subprocess.run(["openssl", "version"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve()
        check_vectors(directory)
        if options.live:
            check_live(directory)
