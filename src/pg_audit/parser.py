"""Lex PostgreSQL input without interpreting function bodies or executing SQL."""

import re
from dataclasses import dataclass

_WORD = re.compile(r"[^\W\d][\w$]*")
_DOLLAR = re.compile(r"\$(?:[^\W\d]\w*)?\$")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_COMMENT = re.compile(r"/\*|\*/")
_ESC_SINGLE_QUOTE = re.compile(r"\\.|''|'", re.DOTALL)
_PRAGMAS = {"allow-destructive", "allow-table-rewrite"}


@dataclass(frozen=True)
class Statement:
    text: str
    line: int
    tokens: tuple[str, ...]
    pragmas: frozenset[str]


def _quoted_end(sql: str, start: int, line: int, escapes: bool) -> int:
    quote = sql[start]
    i = start + 1
    if not escapes:
        while True:
            pos = sql.find(quote, i)
            if pos == -1:
                raise ValueError(f"line {line}: unterminated quoted value")
            if not sql.startswith(quote, pos + 1):
                return pos + 1
            i = pos + 2
    pattern = (
        _ESC_SINGLE_QUOTE
        if quote == "'"
        else re.compile(rf"\\.|{quote}{quote}|{quote}", re.DOTALL)
    )
    for match in pattern.finditer(sql, i):
        if match[0] == quote:
            return match.end()
    raise ValueError(f"line {line}: unterminated quoted value")


def _comment_end(sql: str, start: int, line: int) -> int:
    depth = 1
    for match in _COMMENT.finditer(sql, start + 2):
        depth += 1 if match[0] == "/*" else -1
        if not depth:
            return match.end()
    raise ValueError(f"line {line}: unterminated block comment")


def split_statements(sql: str) -> list[Statement]:
    """Return source spans and normalized tokens. Preserve quoted values as single tokens."""
    statements = []
    tokens: list[str] = []
    pragmas: set[str] = set()
    i = start = depth = 0
    line = first_line = 1
    line_start = 0

    def finish(end: int) -> None:
        if tokens:
            statements.append(
                Statement(sql[start:end].rstrip(), first_line, tuple(tokens), frozenset(pragmas))
            )
        tokens.clear()
        pragmas.clear()

    while i < len(sql):
        ch = sql[i]
        if ch.isspace():
            end = i + 1
        elif sql.startswith("--", i):
            end = sql.find("\n", i)
            if end == -1:
                end = len(sql)
            annotation = sql[i + 2 : end].strip()
            if not tokens and not sql[line_start:i].strip() and annotation in _PRAGMAS:
                pragmas.add(annotation)
        elif sql.startswith("/*", i):
            end = _comment_end(sql, i, line)
        elif ch == ";" and not depth:
            finish(i)
            end = i + 1
        else:
            if not tokens:
                start, first_line = i, line
            if ch in "'\"" or (ch in "eE" and sql.startswith("'", i + 1)):
                escaped = ch in "eE"
                end = _quoted_end(sql, i + int(escaped), line, escaped)
                token = sql[i:end]
            elif ch == "$" and (tag := _DOLLAR.match(sql, i)):
                close = sql.find(tag[0], tag.end())
                if close < 0:
                    raise ValueError(f"line {line}: unterminated dollar quote {tag[0]}")
                end = close + len(tag[0])
                token = sql[i:end]
            elif match := _WORD.match(sql, i) or _NUMBER.match(sql, i):
                end = match.end()
                token = match[0].lower()
            else:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        raise ValueError(f"line {line}: unexpected closing parenthesis")
                token, end = ch, i + 1
            tokens.append(token)
        newlines = sql.count("\n", i, end)
        if newlines:
            line_start = sql.rindex("\n", i, end) + 1
            line += newlines
        i = end
    if depth:
        raise ValueError(f"line {first_line}: unclosed parenthesis")
    finish(i)
    return statements
