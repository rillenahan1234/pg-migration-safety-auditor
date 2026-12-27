SET lock_timeout = '2s';
SET statement_timeout = '5min';

CREATE TABLE public.accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY
);

CREATE TABLE public.ledger_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL,
    account_id bigint NOT NULL,
    amount numeric(18, 2) NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
