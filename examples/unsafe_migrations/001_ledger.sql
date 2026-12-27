CREATE TABLE public.accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY
);

CREATE TABLE public.ledger_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL,
    account_id bigint NOT NULL,
    amount double precision NOT NULL,
    occurred_at timestamp NOT NULL DEFAULT now()
);
