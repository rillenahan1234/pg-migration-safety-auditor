import pytest

from pg_audit.parser import split_statements
from pg_audit.rules import Audit

GUARDS = "SET lock_timeout = '2s'; SET statement_timeout TO '5min';\n"


def codes(sql, guards=True):
    audit = Audit()
    audit.check_file("change.sql", split_statements((GUARDS if guards else "") + sql))
    return [f.rule for f in audit.results()]


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("CREATE INDEX i ON t(id)", ["PG001"]),
        ("CREATE UNIQUE /* concurrently */ INDEX IF NOT EXISTS i ON t(id)", ["PG001"]),
        ("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON t(id)", []),
        ("CREATE INDEX concurrently_idx ON t(id)", ["PG001"]),
        ("CREATE TABLE x (msg text DEFAULT 'DROP TABLE t;')", []),
        ("DO $$BEGIN EXECUTE 'TRUNCATE t'; END;$$", []),
        ("-- CREATE INDEX i ON t(x);\n/* DROP TABLE t; */ SELECT 1", []),
        ("ALTER TABLE t ADD c int NOT NULL", ["PG002"]),
        ("ALTER TABLE t ADD COLUMN IF NOT EXISTS c text NOT NULL DEFAULT 'ok'", []),
        ("ALTER TABLE t ADD c int DEFAULT NULL NOT NULL", ["PG002"]),
        ("ALTER TABLE t ADD c text CHECK (c IS NOT NULL)", []),
        ("ALTER TABLE t ADD c text NOT NULL, ADD d int DEFAULT 42", ["PG002"]),
        ("ALTER TABLE t ADD c numeric(18, 2) DEFAULT 0 NOT NULL", []),
        ("ALTER TABLE t ADD id bigint GENERATED ALWAYS AS IDENTITY NOT NULL", []),
        ("ALTER TABLE t ALTER c SET NOT NULL", []),
        ("DROP TABLE IF EXISTS x CASCADE", ["PG003"]),
        ("TRUNCATE t, u RESTART IDENTITY", ["PG003"]),
        ("DROP INDEX i", []),
        ("-- allow-destructive\nTRUNCATE TABLE x; DROP TABLE y;", ["PG003"]),
        ("-- allow-destructive\nSELECT 1; TRUNCATE t", ["PG003"]),
        ("-- allow-destructive-later\nDROP TABLE t", ["PG003"]),
        ("/* -- allow-destructive */ DROP TABLE t", ["PG003"]),
        ("SELECT '-- allow-destructive'; DROP TABLE t", ["PG003"]),
        ("-- allow-table-rewrite\nDROP TABLE t", ["PG003"]),
        ("CREATE TABLE t (id int, CHECK (tenant_id > 0))", []),
        ("CREATE TABLE t (id int, msg text DEFAULT 'tenant_id')", []),
        ("CREATE TABLE t (tenant_id uuid); ALTER TABLE t FORCE ROW LEVEL SECURITY", ["PG004"]),
        (
            "CREATE TABLE t (tenant_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY;"
            "ALTER TABLE t DISABLE ROW LEVEL SECURITY",
            ["PG004"],
        ),
        ("CREATE TABLE t (tenant_id uuid); DROP TABLE t", ["PG003"]),
        ("CREATE TABLE t (price numeric(12,2), total decimal, balance bigint)", []),
        ("CREATE TABLE t (coffee real, totality double precision)", []),
        ("ALTER TABLE t ADD unit_price float(24)", ["PG005"]),
        ("CREATE TABLE invoice_events (created_at TIMESTAMP(6) WITHOUT TIME ZONE)", ["PG006"]),
        ("CREATE TABLE ledger (ts timestamp)", ["PG006"]),
        ("CREATE TABLE ledger_entries (ts timestamp(3) WITH TIME ZONE, stamp timestamptz)", []),
        ("CREATE TABLE settings (ts timestamp)", []),
        ("ALTER TABLE events ADD occurred_at timestamp", ["PG006"]),
        ("ALTER TABLE t ALTER COLUMN c TYPE bigint USING c::bigint", ["PG007"]),
        ("ALTER TABLE t ALTER c SET DATA TYPE bigint", ["PG007"]),
        ("-- allow-table-rewrite\nALTER TABLE t ALTER c TYPE bigint", []),
        ("-- allow-table-rewrite\nALTER TABLE t ALTER fee TYPE float", ["PG005"]),
        ("-- allow-destructive\nALTER TABLE t ALTER c TYPE bigint", ["PG007"]),
        ("ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (x) REFERENCES u(id)", ["PG008"]),
        ("ALTER TABLE t ADD FOREIGN KEY (x,y) REFERENCES u(id,k) NOT VALID", []),
        ("ALTER TABLE t ADD CONSTRAINT c CHECK (x>0)", []),
        ("ALTER TABLE t ADD FOREIGN KEY (x) REFERENCES u, ADD CHECK (x>0) NOT VALID", ["PG008"]),
        ("CREATE POLICY p ON t FOR INSERT WITH CHECK (true)", ["PG010"]),
        ("CREATE POLICY p ON t FOR UPDATE USING (TRUE)", ["PG010"]),
        ("CREATE POLICY p ON t FOR DELETE USING ((true))", ["PG010"]),
        ("CREATE POLICY p ON t FOR ALL USING (true)", ["PG010"]),
        ("CREATE POLICY p ON t USING (true)", ["PG010"]),
        ("CREATE POLICY p ON t AS RESTRICTIVE FOR DELETE USING (true)", []),
        ("CREATE POLICY p ON t FOR SELECT USING (true)", []),
        ("CREATE POLICY p ON t FOR UPDATE USING (true AND tenant_id = 1)", []),
        ("CREATE POLICY p ON t FOR UPDATE USING (allowed) WITH CHECK (tenant_id = 1)", []),
    ],
)
def test_statement_rules(sql, expected):
    assert codes(sql) == expected


@pytest.mark.parametrize("key", ["tenant_id", "org_id", "coach_id", "client_id"])
def test_tenant_columns(key):
    assert codes(f'CREATE UNLOGGED TABLE IF NOT EXISTS s.t ("{key}" uuid)') == ["PG004"]


@pytest.mark.parametrize(
    ("column", "dtype"),
    [
        ("amount", "float"),
        ("price", "real"),
        ("balance", "double precision"),
        ("fee", "float4"),
        ("total", "float8"),
        ("cost", "float(53)"),
        ("net_revenue", "pg_catalog.float8"),
    ],
)
def test_approximate_money(column, dtype):
    assert codes(f'CREATE TABLE t ("{column}" {dtype})') == ["PG005"]


@pytest.mark.parametrize(
    "settings",
    [
        "",
        "SET lock_timeout = 1;",
        "SET statement_timeout = 5;",
        "SET lock_timeout = 0; SET statement_timeout = '2s';",
        GUARDS + "RESET statement_timeout;",
        GUARDS + "RESET ALL;",
        GUARDS + "SET lock_timeout TO DEFAULT;",
        GUARDS + "SET statement_timeout = '0ms';",
        "BEGIN; SET LOCAL lock_timeout = 1; SET LOCAL statement_timeout = 1; COMMIT;",
        "BEGIN;" + GUARDS + "ROLLBACK;",
        "SELECT 'SET lock_timeout = 1; SET statement_timeout = 5;';",
    ],
)
def test_missing_guards_once_per_file(settings):
    assert codes(settings + "CREATE TABLE x(i int); ALTER TABLE x ADD y int;", False) == ["PG009"]


def test_late_guards_do_not_cover_earlier_ddl():
    assert codes("CREATE TABLE x(i int);" + GUARDS, False) == ["PG009"]


def test_local_guards_in_transaction():
    sql = """BEGIN;
    SET LOCAL lock_timeout TO '2 s';
    SET LOCAL statement_timeout = 30000;
    ALTER TABLE x ADD y int;
    COMMIT;"""
    assert codes(sql, False) == []


def test_dml_needs_no_guards():
    assert codes("UPDATE x SET name = 'CREATE TABLE t';", False) == []


def test_enable_before_create_does_not_protect_future_table():
    assert codes(
        "ALTER TABLE IF EXISTS t ENABLE ROW LEVEL SECURITY; CREATE TABLE t (tenant_id uuid)"
    ) == ["PG004"]


def test_rolled_back_enable_does_not_protect_table():
    assert codes(
        "CREATE TABLE t (tenant_id uuid); BEGIN; ALTER TABLE t ENABLE ROW LEVEL SECURITY; ROLLBACK;"
    ) == ["PG004"]


def test_renamed_table_tracks_enable():
    assert (
        codes(
            "CREATE TABLE t (org_id uuid); ALTER TABLE t RENAME TO entries;"
            "ALTER TABLE entries SET SCHEMA billing;"
            "ALTER TABLE billing.entries ENABLE ROW LEVEL SECURITY"
        )
        == []
    )


def test_recreated_table_does_not_inherit_rls():
    assert codes(
        "CREATE TABLE t (org_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY;"
        "DROP TABLE t; CREATE TABLE t (org_id uuid)"
    ) == ["PG003", "PG004"]
