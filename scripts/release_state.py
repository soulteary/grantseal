"""Remember a verified Release across the serialized tag and web events."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


def api(path):
    url = f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    request = Request(url, headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                                    "Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def published(tag):
    try:
        return api("releases/tags/" + quote(tag, safe=""))
    except HTTPError as error:
        if error.code == 404:
            return None  # A new tag does not have a release yet.
        raise


def verify_download(tag, directory):
    """Check the expected publication layout before hashing any listed files."""
    archives = {f"grantseal_{tag[1:]}_{system}_{arch}." + ("zip" if system == "windows" else "tar.gz")
                for system in ("darwin", "linux", "windows") for arch in ("amd64", "arm64")}
    sboms = {name + ".sbom.cdx.json" for name in archives}
    files = {name + suffix for name in archives | {"checksums.txt"}
             for suffix in ("", ".pem", ".sig")} | sboms
    actual = set()
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Unexpected or empty release entry: {path.name}")
        actual.add(path.name)
    if actual != files:
        raise ValueError(f"Missing or unexpected release files: {sorted(actual ^ files)}")
    listed = set()
    for line in (directory / "checksums.txt").read_text(encoding="ascii").splitlines():
        digest, _, name = line.partition("  ")
        if name in listed or name not in archives | sboms or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Invalid or duplicate manifest entry")
        listed.add(name)
    if listed != archives and listed != archives | sboms:
        raise ValueError("Expected all six archives and either all or no SBOMs")


def inventory(release):
    result = {}
    for asset in release["assets"]:
        name, digest = asset["name"], asset.get("digest") or ""
        if (name in result or asset["state"] != "uploaded" or asset["size"] <= 0
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest)):
            raise ValueError(f"Unfinished or invalid release asset: {name}")
        result[name] = digest
    return result


def receipt(tag, commit, release, directory=None):
    if release["tag_name"] != tag or release["draft"]:
        raise ValueError("Expected a published release for the selected tag")
    assets = inventory(release)
    if "checksums.txt" not in assets:
        raise ValueError("Missing release checksums")
    if directory is not None:
        # Only record the exact bytes downloaded by the cosign verification step.
        local = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in directory.iterdir() if p.is_file()}
        if local != assets:
            raise ValueError("Release inventory differs from the verified download")
    key = json.dumps([tag, commit, release["id"], assets], sort_keys=True).encode()
    return "verified-release-" + hashlib.sha256(key).hexdigest()


def already_verified(tag, commit):
    release = published(tag)
    if not release or not release["assets"]:
        return False
    name = receipt(tag, commit, release)
    for item in api("actions/artifacts?name=" + name)["artifacts"]:
        if item["name"] != name or item["expired"]:
            continue
        run = api(f"actions/runs/{int(item['workflow_run']['id'])}")
        if (run["path"] == ".github/workflows/release.yml"
                and run["event"] in ("push", "release", "workflow_dispatch")
                and run["head_sha"] == commit and run["conclusion"] == "success"):
            return True
    # A partial upload, a replaced file or an expired receipt needs a deliberate
    # recovery. Never delete public assets in response to a second automatic event.
    raise ValueError("Existing assets without a matching successful run. Inspect the release and use manual dispatch to repair it.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", type=Path, metavar="VERIFIED_DIRECTORY")
    mode.add_argument("--check", type=Path, metavar="DOWNLOAD_DIRECTORY")
    args = parser.parse_args()
    if args.check:
        verify_download(args.tag, args.check)
    elif args.record:
        current = published(args.tag)
        if not current:
            raise ValueError("Release is missing after promotion")
        print(receipt(args.tag, args.commit, current, args.record))
    else:
        print("reuse=true" if already_verified(args.tag, args.commit) else "reuse=false")
