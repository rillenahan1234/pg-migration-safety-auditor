SET lock_timeout = '2s';
SET statement_timeout = '5min';

ALTER TABLE public.ledger_events VALIDATE CONSTRAINT ledger_account_fk;
CREATE INDEX CONCURRENTLY ledger_account_idx ON public.ledger_events (account_id);
