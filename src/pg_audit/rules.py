"""Migration checks over normalized tokens, in deployment order."""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from .parser import Statement

Tokens = tuple[str, ...]
Table = tuple[str, ...]


@dataclass(frozen=True)
class Rule:
    severity: str
    message: str
    fix: str


RULES = {
    "PG001": Rule(
        "ERROR",
        "Index build can block writes.",
        "Use CREATE INDEX CONCURRENTLY outside a transaction block.",
    ),
    "PG002": Rule(
        "ERROR",
        "A required column has no default for existing rows.",
        "Add it nullable, backfill in batches, then enforce NOT NULL.",
    ),
    "PG003": Rule(
        "ERROR",
        "Destructive operation needs review.",
        "Verify the target and recovery plan before adding a leading -- allow-destructive.",
    ),
    "PG004": Rule(
        "ERROR",
        "Tenant table ends the migration set without RLS enabled.",
        "Enable row level security and define tenant policies before granting access.",
    ),
    "PG005": Rule(
        "WARNING",
        "Floating-point money can introduce rounding errors.",
        "Use NUMERIC with a suitable scale or store integer minor units.",
    ),
    "PG006": Rule(
        "WARNING",
        "An event or ledger timestamp omits the time zone.",
        "Use TIMESTAMPTZ for instants shared across time zones.",
    ),
    "PG007": Rule(
        "ERROR",
        "Column type change may rewrite the table.",
        "Stage a new column and backfill, or review and add -- allow-table-rewrite.",
    ),
    "PG008": Rule(
        "WARNING",
        "Foreign key validation can hold a SHARE ROW EXCLUSIVE lock during a scan.",
        "Add the key NOT VALID, then run VALIDATE CONSTRAINT separately.",
    ),
    "PG009": Rule(
        "ERROR",
        "DDL lacks a positive timeout guard.",
        "Set both lock_timeout and statement_timeout before DDL in this file.",
    ),
    "PG010": Rule(
        "WARNING",
        "Permissive write policy accepts an unconditional predicate.",
        "Limit USING and WITH CHECK to rows authorized for the current tenant.",
    ),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    detail: str = ""

    @property
    def severity(self) -> str:
        return RULES[self.rule].severity

    @property
    def message(self) -> str:
        return " ".join(filter(None, (RULES[self.rule].message, self.detail)))

    @property
    def fix(self) -> str:
        return RULES[self.rule].fix


_TENANT = {"tenant_id", "org_id", "coach_id", "client_id"}
_MONEY = {"amount", "price", "balance", "fee", "total", "cost", "revenue"}
_EVENTS = {"event", "events", "ledger", "ledgers"}
_CONSTRAINTS = {"constraint", "primary", "unique", "check", "exclude", "foreign", "like"}
_TIMEOUTS = {"lock_timeout", "statement_timeout"}
_DURATION = re.compile(r"\s*(\d+(?:\.\d+)?)\s*(?:us|ms|s|min|h|d)?\s*")


def _skip(t: Tokens, *prefix: str) -> Tokens:
    return t[len(prefix) :] if t[: len(prefix)] == prefix else t


def _identifier(token: str) -> str:
    return token[1:-1].replace('""', '"') if token.startswith('"') else token


def _table(t: Tokens) -> tuple[Table, Tokens]:
    """Treat unqualified references as public. Keep quoted case and dots distinct."""
    t = _skip(_skip(_skip(t, "if", "not", "exists"), "if", "exists"), "only")
    if not t:
        return (), ()
    names = [_identifier(t[0])]
    t = t[1:]
    while len(t) >= 2 and t[0] == ".":
        names.append(_identifier(t[1]))
        t = t[2:]
    if len(names) == 1:
        names.insert(0, "public")
    return tuple(names), _skip(t, "*")


def _parts(t: Tokens) -> Iterator[Tokens]:
    """Split a definition list, collapsing nested expressions and type modifiers."""
    depth = 0
    part = []
    for token in t:
        if token == "(":
            depth += 1
        elif token == ")":
            if not depth:
                break
            depth -= 1
        elif not depth:
            if token == ",":
                if part:
                    yield tuple(part)
                    part.clear()
            else:
                part.append(token)
    if part:
        yield tuple(part)


def _has(t: Tokens, *sequence: str) -> bool:
    return any(t[i : i + len(sequence)] == sequence for i in range(len(t)))


def _column_checks(table: Table, name: str, dtype: Tokens) -> Iterator[tuple[str, str]]:
    dtype = _skip(dtype, "pg_catalog", ".")
    if not dtype:
        return
    floating = dtype[:2] == ("double", "precision") or dtype[0] in {
        "real",
        "float",
        "float4",
        "float8",
    }
    if floating and _MONEY.intersection(name.lower().split("_")):
        yield "PG005", f"Column {name}."
    if (
        dtype[:1] == ("timestamp",)
        and dtype[1:4] != ("with", "time", "zone")
        and _EVENTS.intersection(table[-1].lower().split("_"))
    ):
        yield "PG006", f"Column {name}."


def _broad_policy(t: Tokens) -> bool:
    if _has(t, "as", "restrictive") or _has(t, "for", "select"):
        return False
    for i, keyword in enumerate(t):
        if keyword != "using" and not (keyword == "check" and i and t[i - 1] == "with"):
            continue
        j = i + 1
        while j < len(t) and t[j] == "(":
            j += 1
        depth = j - i - 1
        if depth and t[j : j + depth + 1] == ("true",) + (")",) * depth:
            return True
    return False


class Guards:
    """Track SET and RESET in a file. A migration runner may supply an outer transaction."""

    def __init__(self) -> None:
        self.session: set[str] = set()
        self.local: dict[str, bool] = {}
        self.before: set[str] = set()

    def apply(self, t: Tokens) -> None:
        if t[0] == "begin" or t[:2] == ("start", "transaction"):
            self.before = self.session.copy()
        elif t[0] in {"commit", "end", "rollback", "abort"}:
            if t[0] in {"rollback", "abort"}:
                self.session = self.before.copy()
            self.local.clear()
        elif t[:2] in {("reset", "all"), ("discard", "all")}:
            self.session.clear()
            self.local.clear()
        elif t[0] in {"set", "reset"}:
            args = _skip(_skip(t[1:], "local"), "session")
            if not args or _identifier(args[0]) not in _TIMEOUTS:
                return
            key = _identifier(args[0])
            duration = None
            if len(args) == 3 and args[1] in {"=", "to"}:
                duration = _DURATION.fullmatch(args[2].strip("'"))
            active = bool(duration and float(duration[1]) > 0)
            if t[1] == "local":
                self.local[key] = active
            else:
                self.local.pop(key, None)
                if active:
                    self.session.add(key)
                else:
                    self.session.discard(key)

    def missing(self) -> list[str]:
        return sorted(k for k in _TIMEOUTS if not self.local.get(k, k in self.session))


def _add_checks(table: Table, action: Tokens) -> Iterator[tuple[str, str]]:
    col = _skip(_skip(action[1:], "column"), "if", "not", "exists")
    if not col:
        return
    if col[0] in _CONSTRAINTS:
        if _has(col, "foreign", "key") and not _has(col, "not", "valid"):
            yield "PG008", ""
        return
    name = _identifier(col[0])
    if (
        _has(col, "not", "null")
        and ("default" not in col or _has(col, "default", "null"))
        and not _has(col, "as", "identity")
    ):
        yield "PG002", f"Column {name}."
    yield from _column_checks(table, name, col[1:])


_DDL = {"create", "alter", "drop", "truncate", "reindex", "grant", "revoke", "comment"}


class Audit:
    """One ordered migration set. Resolve tenant findings after the final statement."""

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.tenants: dict[Table, Finding] = {}
        self.enabled: set[Table] = set()

    def check_file(self, path: str, statements: list[Statement]) -> None:
        guards = Guards()
        reported = False
        snapshot = None
        for stmt in statements:
            t = stmt.tokens
            guards.apply(t)
            if t[0] == "begin" or t[:2] == ("start", "transaction"):
                snapshot = self.tenants.copy(), self.enabled.copy()
            elif t[0] in {"commit", "end"}:
                snapshot = None
            elif t[0] in {"rollback", "abort"} and snapshot is not None:
                self.tenants, self.enabled = snapshot
                snapshot = None
            if not reported and t[0] in _DDL and (missing := guards.missing()):
                detail = "Missing " + ", ".join(missing) + "."
                self.findings.append(Finding("PG009", path, stmt.line, detail))
                reported = True
            for code, detail in self._check(stmt, path):
                self.findings.append(Finding(code, path, stmt.line, detail))

    def _create(self, stmt: Statement, path: str) -> Iterator[tuple[str, str]]:
        t = stmt.tokens
        rest = _skip(t[1:], "unique")
        if rest[:1] == ("index",):
            if rest[1:2] != ("concurrently",):
                yield "PG001", ""
            return
        if rest[:1] == ("policy",) and _broad_policy(t):
            yield "PG010", ""
            return
        while rest and rest[0] in {"local", "global", "temp", "temporary", "unlogged"}:
            rest = rest[1:]
        if rest[:1] != ("table",):
            return
        table, body = _table(rest[1:])
        if not table or body[:1] != ("(",):
            return
        for col in _parts(body[1:]):
            if col[0] in _CONSTRAINTS:
                continue
            name = _identifier(col[0])
            if name.lower() in _TENANT:
                self.tenants[table] = Finding("PG004", path, stmt.line, f"Table {'.'.join(table)}.")
            yield from _column_checks(table, name, col[1:])

    def _alter(self, stmt: Statement) -> Iterator[tuple[str, str]]:
        table, actions = _table(stmt.tokens[2:])
        for action in _parts(actions):
            if action[:4] == ("enable", "row", "level", "security"):
                if table in self.tenants:
                    self.enabled.add(table)
            elif action[:4] == ("disable", "row", "level", "security"):
                self.enabled.discard(table)
            elif action[:2] in {("rename", "to"), ("set", "schema")} and len(action) == 3:
                if table in self.tenants:
                    name = _identifier(action[2])
                    target = (*table[:-1], name) if action[0] == "rename" else (name, table[-1])
                    self.tenants[target] = self.tenants.pop(table)
                    if table in self.enabled:
                        self.enabled.remove(table)
                        self.enabled.add(target)
            elif action[0] == "add":
                yield from _add_checks(table, action)
            elif action[0] == "alter":
                col = _skip(action[1:], "column")
                dtype = _skip(col[1:], "set", "data")
                if dtype[:1] == ("type",):
                    if "allow-table-rewrite" not in stmt.pragmas:
                        yield "PG007", f"Column {_identifier(col[0])}."
                    yield from _column_checks(table, _identifier(col[0]), dtype[1:])

    def _check(self, stmt: Statement, path: str) -> Iterator[tuple[str, str]]:
        t = stmt.tokens
        if t[0] == "create":
            yield from self._create(stmt, path)
        elif t[:2] == ("alter", "table"):
            yield from self._alter(stmt)
        elif t[:2] == ("drop", "table") or t[0] == "truncate":
            if "allow-destructive" not in stmt.pragmas:
                yield "PG003", ""
            if t[0] == "drop":
                for target in _parts(t[2:]):
                    table, _ = _table(target)
                    self.tenants.pop(table, None)
                    self.enabled.discard(table)

    def results(self) -> list[Finding]:
        pending = [f for table, f in self.tenants.items() if table not in self.enabled]
        return sorted(self.findings + pending, key=lambda f: (f.path, f.line, f.rule))
