"""Check both signing directions against v1.5.0 using disposable CLI builds.

Run from the checkout root with Python 3, Go, Git, tar and the pinned commit
in local history. No network access, customer orders or production keys needed.
"""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile


BASELINE = "aa6027ad9c43a144fb669ff38adb892570d2956e"  # v1.5.0
SUITES = ("ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "hybrid")


def verify(tool, device, expected, *options):
    command = [tool, "verify", "-json", "-license", "order.lic", "-pubkey", "k1-public.key",
               "-product", "acme-app", "-version", "1.4.0", *options]
    result = subprocess.run(command, cwd=device, capture_output=True)
    data = json.loads(result.stdout)
    allowed = expected == "LICENSE_OK"
    if (result.returncode != (0 if allowed else 1) or data.get("code") != expected
            or data.get("status") != ("valid" if allowed else "invalid")):
        raise ValueError(f"{tool.name} expected {expected}, got {data.get('code')}")
    return data


def round_trip(root, issuer, verifier, suite):
    private = root / (issuer.name + "-" + suite)
    private.mkdir()
    device = private / "device"
    device.mkdir()

    def issue(cmd, *options):
        subprocess.run([issuer, cmd, "-algorithm", suite, *options], cwd=private,
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    issue("keygen", "-key-id", "k1", "-out-dir", ".")
    issue("issue", "-config", Path.cwd() / "examples/issue-config.json",
          "-key", "k1-private.key", "-out", "order.lic")
    for name in ("order.lic", "k1-public.key"):
        shutil.copyfile(private / name, device / name)

    classic = suite == "ed25519"
    policy = ["-policy", "legacy-only" if classic else "require-post-quantum"]
    order = verify(verifier, device, "LICENSE_OK", *policy)
    envelope = json.loads((device / "order.lic").read_bytes())
    if (order["protocol_version"] != (2 if classic else 3)
            or order["algorithm"] != envelope["algorithm"] or order["key_id"] != "k1"):
        raise ValueError("unexpected authenticated metadata")
    issue("revoke-list", "-key", "k1-private.key", "-key-id", "k1", "-list-id", "fleet",
          "-sequence", "12", "-ttl", "24h", "-ids", order["license_id"], "-out", "fleet.rev")
    shutil.copyfile(private / "fleet.rev", device / "fleet.rev")
    verify(verifier, device, "LICENSE_REVOKED", *policy, "-revocation", "fleet.rev",
           "-revocation-list-id", "fleet", "-min-revocation-sequence", "12")
    if verifier.name == "candidate":
        verify(verifier, device, "LICENSE_SIGNATURE_POLICY" if classic else "LICENSE_OK")
    print(f"OK  {issuer.name} -> {verifier.name}  {suite}")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        old = root / "source"
        old.mkdir()
        archive = subprocess.check_output(["git", "archive", BASELINE])
        subprocess.run(["tar", "-xf", "-", "-C", old], input=archive, check=True)
        baseline, candidate = root / "v1.5.0", root / "candidate"
        for checkout, tool in ((old, baseline), (Path.cwd(), candidate)):
            subprocess.run(["go", "build", "-o", tool, "./cmd/license-tool"], cwd=checkout, check=True)
        for issuer, verifier in ((baseline, candidate), (candidate, baseline)):
            for suite in SUITES:
                round_trip(root, issuer, verifier, suite)


if __name__ == "__main__":
    main()
