"""Keep the public tree free of private paths, credentials and unrelated links."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "https://github.com/rillenahan1234"
PORTFOLIO = "https://rillenahan1234.github.io/lenahan-systems/"


def test_author_links():
    readme = (ROOT / "README.md").read_text()
    assert set(re.findall(r"https?://[^\s)]+", readme)) == {AUTHOR, PORTFOLIO}


def test_no_runtime_dependencies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["dependencies"] == []


def test_public_content():
    files = [p for p in ROOT.iterdir() if p.is_file() and p.name != "To-Do List.txt"]
    for folder in ("src/pg_audit", "examples", "tests", ".github"):
        files.extend(
            p for p in (ROOT / folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts
        )
    sensitive = re.compile(
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}"
        r"|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}|postgres(?:ql)?://\S+:\S+@"
    )
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert chr(0x2014) not in text, path
        assert "/Users" + "/" not in text, path
        assert not sensitive.search(text), path
        for url in re.findall(r"https?://[^\s)\"']+", text):
            assert url in {AUTHOR, PORTFOLIO}, path
