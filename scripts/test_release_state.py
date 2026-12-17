"""Exercise automatic publish decisions without using the GitHub API."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import release_state as state


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tag = "v1.4.1"
        self.sha = "a" * 40
        self.asset = dict(name="checksums.txt", state="uploaded", size=3,
                          digest="sha256:" + hashlib.sha256(b"abc").hexdigest())
        self.release = dict(id=1, tag_name=self.tag, draft=False, assets=[self.asset])
        self.name = state.receipt(self.tag, self.sha, self.release)
        self.item = dict(name=self.name, expired=False, workflow_run={"id": 42})
        self.run = dict(path=".github/workflows/release.yml", event="push",
                        head_sha=self.sha, conclusion="success")

    def decision(self):
        responses = {"releases/tags/" + self.tag: self.release,
                     "actions/artifacts?name=" + self.name: {"artifacts": [self.item]},
                     "actions/runs/42": self.run}
        with patch.object(state, "api", side_effect=responses.__getitem__):
            return state.already_verified(self.tag, self.sha)

    def test_consumer_download_requires_all_signed_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = [f"grantseal_1.4.1_{os}_{arch}.{ext}"
                     for os, ext in [("darwin", "tar.gz"), ("linux", "tar.gz"), ("windows", "zip")]
                     for arch in ["arm64", "amd64"]]
            for name in names + ["checksums.txt"]:
                for ending in ["", ".pem", ".sig"]:
                    (root / (name + ending)).write_bytes(b"data")
            for name in names:
                (root / (name + ".sbom.cdx.json")).write_bytes(b"sbom")
            manifest = root / "checksums.txt"
            rows = ["0" * 64 + "  " + name for name in names]
            sboms = [row + ".sbom.cdx.json" for row in rows]
            for bad in [rows[1:], rows + [rows[0]], rows + sboms[:1], rows + ["0" * 64 + "  ../extra"]]:
                manifest.write_text("\n".join(bad))
                with self.assertRaises(ValueError):
                    state.verify_download(self.tag, root)
            manifest.write_text("\n".join(rows))
            state.verify_download(self.tag, root)
            manifest.write_text("\n".join(rows + sboms))
            state.verify_download(self.tag, root)
            (root / "extra").touch()
            with self.assertRaises(ValueError):
                state.verify_download(self.tag, root)
            (root / "extra").unlink()
            (root / "checksums.txt.sig").unlink()
            with self.assertRaises(ValueError):
                state.verify_download(self.tag, root)

    def test_new_tag_or_empty_web_release_builds(self):
        for code in [404, 403, 500]:
            with patch.object(state, "api", side_effect=HTTPError("", code, "", {}, None)):
                if code == 404:
                    self.assertFalse(state.already_verified(self.tag, self.sha))
                else:
                    with self.assertRaises(HTTPError):
                        state.already_verified(self.tag, self.sha)
        self.release["assets"] = []
        self.assertFalse(self.decision())

    def test_either_event_can_finish_first(self):
        for event in ["push", "release"]:
            self.run["event"] = event
            self.assertTrue(self.decision())

    def test_reject_untrusted_or_incomplete_receipt(self):
        for entry, change in [(self.item, {"expired": True}), (self.item, {"name": "other"}),
                              (self.run, {"path": ".github/workflows/ci.yml"}),
                              (self.run, {"event": "pull_request"}),
                              (self.run, {"conclusion": "failure"}),
                              (self.run, {"head_sha": "b" * 40}),
                              (self.asset, {"digest": None}), (self.asset, {"state": "new"}),
                              (self.release, {"draft": True})]:
            with self.subTest(change=change), patch.dict(entry, change), self.assertRaises(ValueError):
                self.decision()

    def test_receipt_binds_release_commit_and_downloaded_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "checksums.txt"
            path.write_bytes(b"abc")
            self.assertEqual(state.receipt(self.tag, self.sha, self.release, root), self.name)
            path.write_bytes(b"def")
            with self.assertRaises(ValueError):
                state.receipt(self.tag, self.sha, self.release, root)
        self.assertNotEqual(state.receipt(self.tag, "b" * 40, self.release), self.name)
        self.release["id"] = 2
        self.assertNotEqual(state.receipt(self.tag, self.sha, self.release), self.name)
        self.release["id"] = 1
        self.asset["digest"] = "sha256:" + "1" * 64
        self.assertNotEqual(state.receipt(self.tag, self.sha, self.release), self.name)
