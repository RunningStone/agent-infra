"""自己写的文档里，链接都打得开。从外层项目原样复制的历史规则文档不查。"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OURS = [ROOT / "README.md", ROOT / "CHANGELOG.md",
        *([ROOT / "integration" / "README.md"] if (ROOT / "runtime").exists() else []),
        ROOT / "skills" / "agent-infra" / "SKILL.md",
        *sorted((ROOT / "docs").glob("*.md")),
        ROOT / "config" / "dual-host-example" / "README.md"]


def anchors(path):
    text = path.read_text(encoding="utf-8")
    found = set(re.findall(r'<a id="([^"]+)"', text))
    for title in re.findall(r"^#+ (.+)$", text, re.M):
        slug = re.sub(r"[^\w\- ]", "", title.strip().lower())
        found.add(slug.replace(" ", "-"))
    return found


class LinkTest(unittest.TestCase):
    def test_links_open(self):
        for path in OURS:
            for link in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
                if link.startswith("http"):
                    continue
                target, _, anchor = link.partition("#")
                full = (path.parent / target).resolve() if target else path
                with self.subTest(file=path.name, link=link):
                    self.assertTrue(full.exists(), f"{path}: missing {full}")
                    if anchor:
                        self.assertIn(anchor, anchors(full))


if __name__ == "__main__":
    unittest.main()
