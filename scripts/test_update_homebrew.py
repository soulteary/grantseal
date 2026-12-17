"""Exercise the release helper without credentials, network or a live tap."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from update_homebrew import update


def fixture(version, start):
    lines = ["class Grantseal < Formula", '  desc "Offline CLI 1.4.0"', f'  version "{version}"']
    digests = []
    for os, system in (("darwin", "macos"), ("linux", "linux")):
        lines.append(f"  on_{system} do")
        for arch, cpu in (("arm64", "arm"), ("amd64", "intel")):
            name = f"grantseal_{version}_{os}_{arch}.tar.gz"
            digest = f"{start:064x}"
            start += 1
            digests.append(f"{digest}  {name}")
            lines.extend([f"    on_{cpu} do",
                          f'      url "https://github.com/soulteary/grantseal/releases/download/v{version}/{name}"',
                          f'      sha256 "{digest}"', "    end"])
        lines.append("  end")
    lines.extend(["  def install", '    bin.install "license-tool"', "  end", "end"])
    digests.append(f"{start:064x}  grantseal_{version}_windows_amd64.zip")
    digests.append(f"{start+1:064x}  grantseal_{version}_linux_arm64.tar.gz.sbom.cdx.json")
    table = ("| `other` | Keep | `1.4.0` |\r\n"
             f"| `grantseal` | 授权 1.4.0 | `{version}` | OS | project | install |\r\n")
    return "\n".join(lines), table, "\n".join(reversed(digests)) + "\n"


class TapTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tap = Path(tmp.name)
        self.rb = self.tap / "Formula/grantseal.rb"
        self.rb.parent.mkdir()
        self.md = self.tap / "README.md"
        self.sums = self.tap / "checksums.txt"
        self.original = fixture("1.4.0", 1)
        self.target = fixture("1.10.0", 10)
        self.rb.write_bytes(self.original[0].encode())
        self.md.write_bytes(self.original[1].encode())
        self.sums.write_bytes(self.target[2].encode())

    def snapshot(self):
        return {p: p.read_bytes() for p in self.tap.rglob("*") if p.is_file()}

    def rejected(self, tag="v1.10.0", exception=ValueError):
        before = self.snapshot()
        with self.assertRaises(exception):
            update(self.tap, tag, self.sums)
        self.assertEqual(self.snapshot(), before)

    def test_only_release_fields_change_and_repeat_is_noop(self):
        update(self.tap, "v1.10.0", self.sums)
        self.assertEqual(self.rb.read_bytes(), self.target[0].encode())
        self.assertEqual(self.md.read_bytes(), self.target[1].encode())
        with patch.object(Path, "replace", side_effect=AssertionError("unexpected write")):
            update(self.tap, "v1.10.0", self.sums)

    def test_reject_unstable_stale_or_conflicting_release(self):
        for tag in ("1.10.0", "v1.10.0-rc1", "v1.10.0+build", "v01.10.0"):
            self.rejected(tag)
        self.sums.write_text(fixture("1.3.9", 10)[2])
        self.rejected("v1.3.9")
        self.sums.write_text(fixture("1.4.0", 10)[2])
        self.rejected("v1.4.0")

    def test_bad_manifest(self):
        data = self.target[2]
        last = data.splitlines()[-1]
        for bad in (data + last, data.removesuffix(last + "\n"), data.replace("1.10.0", "1.10.1"),
                    data.replace(last[:64], "z" * 64), data.replace("darwin", "../darwin"),
                    data.replace(last[:64], f"{11:064x}")):
            self.sums.write_text(bad)
            self.rejected()

    def test_tap_drift_is_not_silently_repaired(self):
        rb, md, _ = self.original
        for bad in (rb.replace("on_arm", "on_intel", 1), rb.replace("darwin", "linux", 1),
                    rb.replace("github.com", "example.com"), rb + '\n  sha256 "extra"'):
            self.rb.write_bytes(bad.encode())
            self.rejected()
        self.rb.write_bytes(rb.encode())
        for bad in (md + md, md.replace("grantseal", "other"), md.replace("1.4.0", "1.4.1")):
            self.md.write_bytes(bad.encode())
            self.rejected()

    def test_failed_second_replace_restores_first(self):
        replace = Path.replace

        def fail(source, destination):
            if destination == self.md:
                raise OSError("fixture write failure")
            return replace(source, destination)

        with patch.object(Path, "replace", fail):
            self.rejected(exception=OSError)
