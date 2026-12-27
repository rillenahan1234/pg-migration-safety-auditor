import pytest

from pg_audit.parser import split_statements


@pytest.mark.parametrize(
    "literal",
    [
        "'a;--b/*c*/'",
        "'can''t;stop'",
        r"E'can\'t;stop'",
        '"semi;""quoted"',
        "$$begin; raise notice 'x'; end;$$",
        "$outer$select $inner$; $inner$; -- ;\n$outer$",
        "$_T2$one; $t2$; two;$_T2$",
    ],
)
def test_literals_are_one_token(literal):
    first, last = split_statements(f"SELECT {literal}; SELECT 42")
    assert first.tokens == ("select", literal)
    assert last.text == "SELECT 42"


def test_lines_follow_multiline_comments_and_bodies():
    sql = """-- ignored;
    /* first /* nested ; */ still comment; */
    DO $fn$
    BEGIN
      PERFORM 1;
    END;
    $fn$;
    -- last comment
    DROP TABLE t;"""
    body, drop = split_statements(sql)
    assert body.line == 3
    assert drop.line == 9
    assert drop.tokens == ("drop", "table", "t")


def test_comments_are_separators():
    (stmt,) = split_statements("CREATE/*comment*/UNIQUE -- ignored\n INDEX i ON t(id);")
    assert stmt.tokens[:3] == ("create", "unique", "index")


def test_empty_and_comment_only():
    assert split_statements("; -- x;\n ;/*foo*/; -- more") == []


def test_identifier_can_contain_dollar_signs():
    assert split_statements("SELECT x$tag$;")[0].tokens == ("select", "x$tag$")


@pytest.mark.parametrize("broken", ["'", '"', "$$", "$tag$", "/*", "(", ")"])
def test_incomplete_input_reports_line(broken):
    with pytest.raises(ValueError, match="line 2"):
        split_statements("SELECT 1;\nSELECT " + broken)


def test_only_standalone_leading_comment_sets_pragma():
    a, b, c = split_statements(
        "SELECT 1; -- allow-destructive\nDROP TABLE t;\n-- allow-destructive\nTRUNCATE q;"
    )
    assert not a.pragmas and not b.pragmas
    assert c.pragmas == {"allow-destructive"}
