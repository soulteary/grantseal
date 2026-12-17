"""Update a clean tap checkout from a previously verified release manifest.

No downloads or Git operations. The caller publishes both files in one commit.
"""

import argparse
from contextlib import ExitStack
from pathlib import Path
import re
from tempfile import NamedTemporaryFile


DOWNLOAD = "https://github.com/soulteary/grantseal/releases/download"
SYSTEMS = {"macos": "darwin", "linux": "linux"}
CPUS = {"arm": "arm64", "intel": "amd64"}
VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"


def manifest(text, version):
    names = {f"grantseal_{version}_{os}_{arch}.tar.gz"
             for os in SYSTEMS.values() for arch in CPUS.values()}
    archives = names | {f"grantseal_{version}_windows_{a}.zip" for a in CPUS.values()}
    allowed = archives | {a + ".sbom.cdx.json" for a in archives}
    hashes = {}
    for line in text.splitlines():
        digest, _, name = line.partition("  ")
        if (not re.fullmatch("[0-9a-f]{64}", digest) or name not in allowed
                or name in hashes):
            raise ValueError("unexpected or duplicate checksum entry")
        hashes[name] = digest
    if not names <= hashes.keys() or len({hashes[n] for n in names}) != len(names):
        raise ValueError("expected four distinct macOS and Linux archive digests")
    return hashes


def formula(text, version, hashes):
    # Match the existing tap's platform layout, including architecture order.
    # An unexpected selector must never pair a valid hash with the wrong CPU.
    lines = text.splitlines(keepends=True)
    fields = iter((i, line.strip()) for i, line in enumerate(lines)
                  if re.match(r"\s*(class|version|on_\w+|url|sha256)\b", line))

    def expect(pattern, replacement=None):
        index, field = next(fields, (None, ""))
        match = re.fullmatch(pattern, field)
        if not match:
            raise ValueError(f"unexpected formula layout near {field!r}")
        if replacement is not None:
            lines[index] = lines[index].replace(field, replacement, 1)
        return match

    expect("class Grantseal < Formula")
    old = expect(f'version "({VERSION})"', f'version "{version}"')[1]
    if tuple(map(int, version.split("."))) < tuple(map(int, old.split("."))):
        raise ValueError(f"refusing downgrade from {old} to {version}")
    for system, os in SYSTEMS.items():
        expect(f"on_{system} do")
        for cpu, arch in CPUS.items():
            expect(f"on_{cpu} do")
            suffix = f"{os}_{arch}.tar.gz"
            name = f"grantseal_{version}_{suffix}"
            prior = f'url "{DOWNLOAD}/v{old}/grantseal_{old}_{suffix}"'
            expect(re.escape(prior), f'url "{DOWNLOAD}/v{version}/{name}"')
            expect('sha256 "[0-9a-f]{64}"', f'sha256 "{hashes[name]}"')
    if next(fields, None) is not None:
        raise ValueError("unexpected extra formula field")
    updated = "".join(lines)
    if version == old and text != updated:
        raise ValueError(f"published digests changed for {old}")
    return old, updated


def readme(text, old, version):
    lines = text.splitlines(keepends=True)
    rows = [i for i, line in enumerate(lines) if re.match(r"^\s*\|\s*`grantseal`\s*\|", line)]
    if len(rows) != 1:
        raise ValueError("expected one grantseal row")
    cells = lines[rows[0]].split("|")
    if len(cells) != 8 or cells[3].strip() != f"`{old}`":
        raise ValueError("grantseal table and formula versions disagree")
    cells[3] = cells[3].replace(old, version)
    lines[rows[0]] = "|".join(cells)
    return "".join(lines)


def update(tap, tag, checksums):
    if not re.fullmatch("v" + VERSION, tag):
        raise ValueError("expected a stable vMAJOR.MINOR.PATCH tag")
    version = tag[1:]
    hashes = manifest(checksums.read_text(encoding="ascii"), version)
    rb, md = tap / "Formula/grantseal.rb", tap / "README.md"
    if rb.parent.is_symlink() or any(p.is_symlink() or not p.is_file() for p in (rb, md)):
        raise ValueError("expected regular tap files")
    original = rb.read_bytes().decode()
    old, new_rb = formula(original, version, hashes)
    new_md = readme(md.read_bytes().decode(), old, version)
    if old == version:
        return

    # Preflight both files, then stage beside their destinations for atomic
    # replacement. A failed run must not be committed by the caller.
    with ExitStack() as cleanup:
        staged = {}
        for path, content in ((rb, new_rb), (md, new_md)):
            with NamedTemporaryFile(dir=path.parent, delete=False) as out:
                staged[path] = temp = Path(out.name)
                cleanup.callback(temp.unlink, missing_ok=True)
                out.write(content.encode())
            temp.chmod(path.stat().st_mode & 0o777)
        staged[rb].replace(rb)
        try:
            staged[md].replace(md)
        except OSError:
            rb.write_bytes(original.encode())
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tap", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--checksums", type=Path, required=True)
    args = parser.parse_args()
    try:
        update(args.tap, args.tag, args.checksums)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
