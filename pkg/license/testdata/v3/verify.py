"""Optional fixture check with Python 3 and OpenSSL >= 3.5 on PATH.

Run 'python3 pkg/license/testdata/v3/verify.py' from the repository root.
Uses only pinned public examples. This is not a general license verifier:
no application policy, replay store or verification clock is evaluated.
"""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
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


def check(directory, pair, algorithm, purpose):
    doc = pair[purpose]
    env = doc["envelope"]
    kid = pair["key_id"]
    version = 2 if algorithm == "Ed25519" else 3
    if (pair["algorithm"] != algorithm or pair["protocol_version"] != version
            or env["algorithm"] != algorithm or env["key_id"] != kid):
        raise ValueError("unexpected algorithm, version or key ID")

    raw = decode(env["payload"])
    # These fixtures use integers, UTF-8 strings and no U+2028/U+2029.
    claims = json.loads(raw)
    canonical = json.dumps(claims, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if (canonical != doc["canonical_utf8"] or raw != canonical.encode("utf-8")
            or claims["key_id"] != kid or claims["schema_version"] != 2):
        raise ValueError("nonmatching canonical claims")

    prefix = f"grantseal/{purpose}/v{version}\0"
    if version == 2:
        public = decode(pair["public_key"])
        sig = decode(env["signature"])
    else:
        if env["protocol_version"] != 3 or env["purpose"] != purpose:
            raise ValueError("unexpected v3 header")
        tag, suite, encoded = pair["public_key"].split(":")
        if tag != "grantseal-public-v3" or suite != algorithm:
            raise ValueError("unexpected public key type")
        public = decode(encoded)
        single, = env["signatures"]
        sig = decode(single)
        prefix += f"{algorithm}\0{kid}\0"

    message = prefix.encode("ascii") + raw
    if message != decode(doc["signing_input_b64url"]):
        raise ValueError("unexpected signing input")
    if algorithm != HYBRID:
        verify_component(directory, algorithm, public, message, sig)
        return

    # RFC 10073, OID 1.3.6.1.5.5.7.6.48. The application context is empty.
    if len(public) != 1984 or len(sig) != 3373:
        raise ValueError("incomplete composite")
    label = "COMPSIG-MLDSA65-Ed25519-SHA512"
    rep = (b"CompositeAlgorithmSignatures2025" + label.encode("ascii")
           + b"\0" + hashlib.sha512(message).digest())
    verify_component(directory, "ML-DSA-65", public[:1952], rep, sig[:3309], label)
    verify_component(directory, "Ed25519", public[1952:], rep, sig[3309:])


if __name__ == "__main__":
    subprocess.run(["openssl", "version"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        for name, alg in CASES.items():
            path = Path(__file__).with_name(name + ".json")
            vector = json.loads(path.read_text(encoding="utf-8"))
            for kind in ("license", "revocation"):
                check(Path(tmp), vector, alg, kind)
                print(f"OK  {alg}  {kind}")
