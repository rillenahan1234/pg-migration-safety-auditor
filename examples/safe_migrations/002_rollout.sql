BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5min';

ALTER TABLE public.ledger_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_entries ON public.ledger_events
    USING (tenant_id = current_setting('app.tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);

ALTER TABLE public.ledger_events ADD COLUMN currency text NOT NULL DEFAULT 'USD';
ALTER TABLE public.ledger_events ADD CONSTRAINT ledger_account_fk
    FOREIGN KEY (account_id) REFERENCES public.accounts (id) NOT VALID;
COMMIT;
