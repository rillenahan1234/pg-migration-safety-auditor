"""Scan local files in a stable order and render findings without source SQL."""

import json
from pathlib import Path
from urllib.parse import quote

from .parser import split_statements
from .rules import RULES, Audit, Finding


def scan(path: Path | str) -> list[Finding]:
    root = Path(path)
    if root.is_file():
        files = [root]
    elif root.is_dir():
        files = sorted(
            (p for p in root.rglob("*") if p.is_file() and p.suffix.lower() == ".sql"),
            key=lambda p: p.as_posix(),
        )
        if not files:
            raise ValueError(f"{root}: no SQL files found")
    else:
        raise ValueError(f"{root}: expected a SQL file or directory")

    audit = Audit()
    for file in files:
        try:
            statements = split_statements(file.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            raise ValueError(f"{file}: {exc}") from exc
        audit.check_file(file.as_posix(), statements)
    return audit.results()


def _record(f: Finding) -> dict:
    return {
        "rule": f.rule,
        "severity": f.severity,
        "path": f.path,
        "line": f.line,
        "message": f.message,
        "fix": f.fix,
    }


def _sarif(findings: list[Finding]) -> dict:
    driver = {
        "name": "pg-migration-safety-auditor",
        "rules": [
            {"id": code, "shortDescription": {"text": rule.message}, "help": {"text": rule.fix}}
            for code, rule in RULES.items()
        ],
    }
    results = []
    for f in findings:
        uri = Path(f.path).as_uri() if Path(f.path).is_absolute() else quote(f.path)
        location = {"artifactLocation": {"uri": uri}, "region": {"startLine": f.line}}
        results.append(
            {
                "ruleId": f.rule,
                "level": f.severity.lower(),
                "message": {"text": f"{f.message} {f.fix}"},
                "locations": [{"physicalLocation": location}],
            }
        )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}


def _cell(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "\\`")
    )


def render(findings: list[Finding], fmt: str = "md") -> str:
    errors = sum(f.severity == "ERROR" for f in findings)
    warnings = len(findings) - errors
    if fmt == "json":
        report = {
            "summary": {"errors": errors, "warnings": warnings},
            "findings": [_record(f) for f in findings],
        }
        return json.dumps(report, indent=2)
    if fmt == "sarif":
        return json.dumps(_sarif(findings), indent=2)
    if fmt != "md":
        raise ValueError(f"unknown format: {fmt}")
    lines = ["# PostgreSQL migration audit", "", f"Errors: {errors} | Warnings: {warnings}"]
    if findings:
        lines.extend(
            [
                "",
                "| Rule | Severity | Location | Finding | Fix |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            cells = [f.rule, f.severity, f"{f.path}:{f.line}", f.message, f.fix]
            lines.append("| " + " | ".join(map(_cell, cells)) + " |")
    else:
        lines.extend(["", "No findings."])
    return "\n".join(lines)
