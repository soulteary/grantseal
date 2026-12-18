"""Offline checks for the public SDK reference and release verification examples."""

from pathlib import Path
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
GUIDES = (ROOT / "docs/enUS/README.md", ROOT / "docs/zhCN/README.md")


class DocumentationTest(unittest.TestCase):
    def test_error_codes(self):
        source = (ROOT / "pkg/license/errors.go").read_text(encoding="utf-8")
        codes = re.findall(r'^\s*Code\w+\s+Code\s*=\s*"(LICENSE_[A-Z_]+)"', source, re.M)
        self.assertIn("LICENSE_OK", codes)
        for guide in GUIDES:
            with self.subTest(guide=guide):
                text = guide.read_text(encoding="utf-8")
                entries = re.findall(r"^- \*\*`(LICENSE_[A-Z_]+)`\*\*", text, re.M)
                self.assertCountEqual(entries, codes)

    def test_release_examples(self):
        examples = []
        for guide in GUIDES:
            text = guide.read_text(encoding="utf-8")
            blocks = re.findall(r"^```bash\n(.*?)^```$", text, re.M | re.S)
            examples.append([b for b in blocks if "gh attestation verify" in b])
        self.assertEqual(examples[0], examples[1])
        self.assertEqual(len(examples[0]), 2)
        for block in examples[0]:
            self.assertNotRegex(block, r"<(version|os|arch|tag)>")
            self.assertIn("--certificate-identity ", block)
            self.assertIn("@refs/tags/$tag", block)
            if shutil.which("bash"):
                # Parse only. Never run commands from Markdown in CI.
                subprocess.run(["bash", "-n"], input=block, text=True, check=True)


if __name__ == "__main__":
    unittest.main()
