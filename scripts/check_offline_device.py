"""Run offline signature checks on a trusted Grantseal CLI (v1.5+) and public test vectors.

Run on the target with Python 3.8+ and an explicit path to the local binary.
Only inspect is invoked. This tests neither entitlement validity nor performance.
"""

import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile


SUITES = {
    "ed25519": "Ed25519",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "hybrid": "MLDSA65-Ed25519-SHA512",
}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"status": "failed", "check": "arguments"}))
        self.exit(2)


def inspect(tool, work, kid, envelope, suite):
    # Using an allowlist also tests rejection of hybrid under a policy
    # restricted to standalone ML-DSA-65.
    policy = {"mode": "legacy-compatible", "allowed_algorithms": [suite]}
    (work / "policy.json").write_text(json.dumps(policy), encoding="ascii")
    (work / "sample.lic").write_text(json.dumps(envelope), encoding="ascii")
    proc = subprocess.run(
        [str(tool), "inspect", "-json", "-license", "sample.lic", "-key-id", kid,
         "-pubkey", "public.key", "-policy-file", "policy.json"],
        cwd=work, timeout=10, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def check_suite(tool, work, vectors, name, algorithm, result):
    case = vectors / (name + ".json")
    if not case.is_file():
        raise ValueError
    with case.open("rb") as stream:
        data = stream.read(65536 + 1)
    if len(data) > 65536:
        raise ValueError
    vector = json.loads(data)
    env = vector["license"]["envelope"]
    (work / "public.key").write_text(vector["public_key"], encoding="ascii")
    version = 2 if name == "ed25519" else 3
    kid = "fixture-v2" if version == 2 else "fixture-" + name

    result["check"] = "signature"
    rc, body = inspect(tool, work, kid, env, name)
    if (rc != 0 or body["status"] != "verified" or body["code"] != "LICENSE_OK"
            or body["entitlements_checked"] is not False or body["purpose"] != "license"
            or body["key_id"] != kid or body["algorithm"] != algorithm
            or body["protocol_version"] != version
            or body["payload"] != json.loads(vector["license"]["canonical_utf8"])):
        raise ValueError
    result["checks"] += 1

    result["check"] = "policy"
    other = "hybrid" if name != "hybrid" else "ml-dsa-65"
    denied = (1, {"status": "invalid", "code": "LICENSE_SIGNATURE_POLICY"})
    if inspect(tool, work, kid, env, other) != denied:
        raise ValueError
    result["checks"] += 1

    # Flip a bit in each component independently. Preserve length and encoding.
    signature = env["signature"] if version == 2 else env["signatures"][0]
    for index in ([0, -1] if name == "hybrid" else [0]):
        result["check"] = "altered_signature" if index == 0 else "altered_ed25519_component"
        raw = bytearray(base64.urlsafe_b64decode(signature))
        raw[index] ^= 1
        changed = base64.urlsafe_b64encode(raw).decode("ascii")
        env.update({"signature": changed} if version == 2 else {"signatures": [changed]})
        invalid = (1, {"status": "invalid", "code": "LICENSE_SIGNATURE_INVALID"})
        if inspect(tool, work, kid, env, name) != invalid:
            raise ValueError
        result["checks"] += 1


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tool", type=Path, required=True, help="trusted license-tool executable")
    parser.add_argument("--vectors", type=Path, default=Path("pkg/license/testdata/v3"))
    args = parser.parse_args()
    result = {"status": "failed", "checks": 0, "check": "tool"}
    try:
        tool = args.tool.resolve(strict=True)
        if not tool.is_file():
            raise ValueError
        with tempfile.TemporaryDirectory() as directory:
            for name, algorithm in SUITES.items():
                result.update(suite=name, check="fixture")
                check_suite(tool, Path(directory), args.vectors, name, algorithm, result)
    except (OSError, ValueError, TypeError, LookupError, RuntimeError, subprocess.SubprocessError):
        # Keep paths, fixture contents and the command's diagnostics out of reports.
        print(json.dumps(result))
        return 1
    print(json.dumps({"status": "passed", "checks": result["checks"], "suites": list(SUITES)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
