SET lock_timeout = '2s';
SET statement_timeout = '5min';

ALTER TABLE public.ledger_events ADD COLUMN currency text NOT NULL;
ALTER TABLE public.ledger_events ALTER COLUMN amount TYPE numeric(18, 2);
ALTER TABLE public.ledger_events ADD CONSTRAINT ledger_account_fk
    FOREIGN KEY (account_id) REFERENCES public.accounts (id);
CREATE INDEX ledger_account_idx ON public.ledger_events (account_id);
CREATE POLICY edit_entries ON public.ledger_events FOR UPDATE USING (true);
DROP TABLE IF EXISTS public.ledger_import_staging;
