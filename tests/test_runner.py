import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from pg_audit.cli import main
from pg_audit.rules import RULES, Finding
from pg_audit.runner import render, scan

ROOT = Path(__file__).resolve().parents[1]
SAFE = "examples/safe_migrations"
UNSAFE = "examples/unsafe_migrations"
GUARDS = "SET lock_timeout = 500; SET statement_timeout = '30s';\n"


def run_cli(*args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    prev_cwd = Path.cwd()
    try:
        if prev_cwd != ROOT:
            os.chdir(ROOT)
        with redirect_stdout(stdout), redirect_stderr(stderr):
            returncode = main([str(arg) for arg in args])
    finally:
        if prev_cwd != ROOT:
            os.chdir(prev_cwd)
    return SimpleNamespace(
        returncode=returncode, stdout=stdout.getvalue(), stderr=stderr.getvalue()
    )


def test_safe_fixture_uses_later_rls():
    assert scan(SAFE) == []
    assert [f.rule for f in scan(Path(SAFE) / "001_ledger.sql")] == ["PG004"]


def test_exact_unsafe_findings():
    findings = scan(UNSAFE)
    assert [(f.rule, Path(f.path).name, f.line) for f in findings] == [
        ("PG009", "001_ledger.sql", 1),
        ("PG004", "001_ledger.sql", 5),
        ("PG005", "001_ledger.sql", 5),
        ("PG006", "001_ledger.sql", 5),
        ("PG002", "002_rollout.sql", 4),
        ("PG007", "002_rollout.sql", 5),
        ("PG008", "002_rollout.sql", 6),
        ("PG001", "002_rollout.sql", 8),
        ("PG010", "002_rollout.sql", 9),
        ("PG003", "002_rollout.sql", 10),
    ]
    assert all(f.fix and f.message for f in findings)
    assert {f.rule for f in findings if f.severity == "ERROR"} == {
        "PG001",
        "PG002",
        "PG003",
        "PG004",
        "PG007",
        "PG009",
    }


@pytest.mark.parametrize(
    ("created", "enabled", "expected"),
    [
        ("acme.x", "other.x", ["PG004"]),
        ("acme.x", "acme.x", []),
        ("x", "public.x", []),
        ('"X"', "x", ["PG004"]),
        ('"x"', "X", []),
        ('"a.b"', "a.b", ["PG004"]),
        ('"acme"."Entry"', 'acme."Entry"', []),
    ],
)
def test_schema_identity(tmp_path, created, enabled, expected):
    sub = tmp_path / "ddl"
    sub.mkdir()
    (sub / "002.SQL").write_text(
        GUARDS + f"ALTER TABLE IF EXISTS ONLY {enabled} ENABLE ROW LEVEL SECURITY;"
    )
    (sub / "001.sql").write_text(GUARDS + f"CREATE TABLE {created}(org_id uuid);")
    (tmp_path / "ignore.txt").write_text("DROP TABLE x;")
    assert [f.rule for f in scan(tmp_path)] == expected


def test_each_file_needs_its_own_guards(tmp_path):
    (tmp_path / "001.sql").write_text(GUARDS + "CREATE TABLE x(i int);")
    (tmp_path / "002.sql").write_text("ALTER TABLE x ADD y int;")
    (finding,) = scan(tmp_path)
    assert finding.rule == "PG009"
    assert finding.path.endswith("002.sql")


def test_bom_and_utf8(tmp_path):
    file = tmp_path / "test.sql"
    file.write_text("\ufeff" + GUARDS + 'DROP TABLE "café";')
    assert [f.rule for f in scan(file)] == ["PG003"]


def test_markdown_cli():
    result = run_cli(UNSAFE, "--format", "md")
    assert result.returncode == 2
    assert not result.stderr
    assert "Errors: 6 | Warnings: 4" in result.stdout
    assert "| PG001 | ERROR | examples/unsafe_migrations/002_rollout.sql:8 |" in result.stdout
    assert RULES["PG001"].fix in result.stdout


def test_markdown_escapes_names():
    report = render([Finding("PG009", "one|two<em>.sql", 1)])
    assert r"one\|two&lt;em&gt;.sql:1" in report


def test_clean_cli():
    result = run_cli(SAFE)
    assert result.returncode == 0
    assert "No findings." in result.stdout


def test_json_cli():
    result = run_cli(UNSAFE, "--format", "json")
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["summary"] == {"errors": 6, "warnings": 4}
    assert len(report["findings"]) == 10
    assert set(report["findings"][0]) == {"rule", "severity", "path", "line", "message", "fix"}


def test_sarif_cli():
    result = run_cli(UNSAFE, "--format", "sarif")
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(RULES)
    assert len(run["results"]) == 10
    first = run["results"][0]
    assert first["level"] == "error"
    assert first["ruleId"] == "PG009"
    assert first["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": f"{UNSAFE}/001_ledger.sql"},
        "region": {"startLine": 1},
    }


def test_warning_only_success_and_encoded_uri(tmp_path):
    file = tmp_path / "billing #1.sql"
    file.write_text(GUARDS + "CREATE TABLE x (amount real);")
    result = run_cli(file, "--format", "sarif")
    assert result.returncode == 0
    (warning,) = json.loads(result.stdout)["runs"][0]["results"]
    assert warning["level"] == "warning"
    assert warning["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == file.as_uri()


@pytest.mark.parametrize("case", ["missing", "empty", "unclosed", "encoding"])
def test_bad_input_fails_without_clean_report(tmp_path, case):
    file = tmp_path / "bad.sql"
    if case == "unclosed":
        file.write_text("SELECT 1;\nDO $$BEGIN")
    if case == "encoding":
        file.write_bytes(b"\xff")
    result = run_cli(tmp_path if case == "empty" else file)
    assert result.returncode == 1
    assert not result.stdout
    assert "pg-audit:" in result.stderr
    assert "Traceback" not in result.stderr
    if case == "unclosed":
        assert "bad.sql: line 2" in result.stderr


def test_no_sql_literals_in_reports(tmp_path):
    file = tmp_path / "sample.sql"
    file.write_text("CREATE TABLE x (cost real, msg text DEFAULT 'internal sample');")
    for fmt in ["md", "json", "sarif"]:
        assert "internal sample" not in render(scan(file), fmt)


def test_cli_subprocess_smoke():
    result = subprocess.run(
        [sys.executable, "-m", "pg_audit", SAFE],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert not result.stderr
    assert "No findings." in result.stdout
