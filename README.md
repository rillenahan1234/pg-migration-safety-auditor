# PostgreSQL Migration Safety Auditor

Review a migration directory before deployment. The auditor reads SQL locally and
reports lock risks, destructive changes, and tenant tables left without row level
security (RLS). It needs Python 3.11 or newer, has no runtime dependencies, and
never connects to a database.

## Try it

From a checkout, run the examples without installing anything.

```sh
export PYTHONPATH=src
python3 -m pg_audit examples/safe_migrations
python3 -m pg_audit examples/unsafe_migrations --format md
```

The safe set exits with 0. The unsafe set exits with 2 and produces six errors
and four warnings. For example, `002_rollout.sql` adds a required column on
line 4, then changes an existing column's type on line 5. Each finding points to
the first line of its statement and includes a suggested fix.

For a persistent command, install the package in a virtual environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install .
pg-audit examples/safe_migrations --format json
```

## What changes the result

Scan the files that will run together, in deployment order. Directories are
searched recursively for `.sql` files, sorted by path. Zero-pad migration
numbers so `010.sql` follows `009.sql`.

```sh
pg-audit examples/safe_migrations/001_ledger.sql
pg-audit examples/safe_migrations
```

The first command reports PG004 because `ledger_events` has a tenant key.
The second sees the matching `ENABLE ROW LEVEL SECURITY` in `002_rollout.sql`.
PG004 checks the final state. Keep a new table inaccessible until RLS and its
policies are in place. In the example, the application must supply a trusted
tenant context for the policy.

| Rule | Level | Trigger | Review action |
| --- | --- | --- | --- |
| PG001 | ERROR | Index build without `CONCURRENTLY` | Build concurrently outside a transaction block where supported. |
| PG002 | ERROR | Required column added without a default or with `DEFAULT NULL` | Backfill before enforcing the constraint, or choose a valid default. |
| PG003 | ERROR | Unapproved `DROP TABLE` or `TRUNCATE` | Check the target and recovery plan. |
| PG004 | ERROR | Table created with `tenant_id`, `org_id`, `coach_id` or `client_id` ends without RLS | Enable RLS and test policies as an application role. |
| PG005 | WARNING | Approximate numeric type for a money column | Use `NUMERIC`, `DECIMAL` or integer minor units. |
| PG006 | WARNING | Timestamp without time zone on an event or ledger table | Use `TIMESTAMPTZ` for instants. |
| PG007 | ERROR | Column type change that could rewrite a table | Stage and backfill a replacement column, or review the change. |
| PG008 | WARNING | Foreign key added without `NOT VALID` | Separate constraint creation from validation to shorten the stronger lock. |
| PG009 | ERROR | DDL without both positive timeout settings | Set both before DDL in each file. |
| PG010 | WARNING | Permissive write policy with `USING (true)` or `WITH CHECK (true)` | Restrict existing and proposed rows by tenant. |

PG005 matches the words `amount`, `price`, `balance`, `fee`, `total`, `cost`
and `revenue` in underscore-separated names. PG006 matches `event`, `events`,
`ledger` and `ledgers` the same way. Both checks cover table creation, added
columns and type changes. PG010 includes policies that default to `FOR ALL`.

## Timeouts and review exceptions

PG009 reports the first unguarded DDL statement per file. Use literal positive
durations. Choose limits for the workload and migration runner.

```sql
SET lock_timeout = '2s';
SET statement_timeout = '5min';

-- allow-destructive
DROP TABLE IF EXISTS staging.previous_import;

-- allow-table-rewrite
ALTER TABLE staging.import_rows ALTER COLUMN row_number TYPE bigint;
```

Each standalone annotation applies only to the next statement and only to its
own rule. A trailing comment, block comment or quoted string cannot approve a
change. `SET LOCAL` assumes a transaction opened by the file or runner. Local
settings expire at transaction end. Run concurrent index builds in autocommit
mode with session settings.

## Reports and exit status

`--format md` is the default. JSON contains `summary` and `findings`. The
`sarif` format emits a SARIF 2.1.0 subset with rule metadata, locations and
remediation text. Use repository-relative paths for portable reports.

```sh
pg-audit examples/unsafe_migrations --format json > audit.json
pg-audit examples/unsafe_migrations --format sarif > audit.sarif
```

| Exit | Meaning |
| --- | --- |
| 0 | No errors. Warnings may be present. |
| 1 | Input problem, such as a missing path, empty directory or unterminated quote. |
| 2 | At least one error, or invalid CLI arguments. |

Reports go to standard output. Input and argument diagnostics go to standard
error. Reports contain filenames and identifiers, so review them before sharing.

## Scope

The lexer handles nested block comments, line comments, escaped quotes,
quoted identifiers, and tagged or untagged dollar strings. Function bodies
and dynamic SQL stay opaque. Use plain UTF-8 SQL. Client commands, inline
`COPY` data, savepoints and custom `search_path` resolution are outside scope.
Unqualified tables resolve to `public`. RLS tracking covers explicit column
definitions in `CREATE TABLE`, subsequent enable/disable, renames, schema moves
and drops. It cannot infer existing database state, grants or policy coverage.

A type change may be metadata-only. PG007 flags it for review because the old
type and live catalog are unavailable. A clean report still needs a rehearsal
against representative data and application roles.

## Development

```sh
python3 -m pip install -e '.[dev]'
python3 -m pytest -v
ruff check .
```

[Riley Lenahan](https://github.com/rillenahan1234) · [Portfolio](https://rillenahan1234.github.io/lenahan-systems/)
