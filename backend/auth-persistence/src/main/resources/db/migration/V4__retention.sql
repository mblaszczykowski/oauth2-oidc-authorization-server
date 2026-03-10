-- Nothing in the system ever deleted expired rows. The worst case is authorization_codes: a
-- code that expired UNUSED wasn't even marked used (the `expires_at > now()` predicate in
-- consumeByCodeHash simply skips it), so it grew without bound.
--
-- Cleanup is a database function, not an application loop: single index-backed queries, run
-- from a schedule under an advisory lock (RetentionScheduler).

CREATE OR REPLACE FUNCTION purge_expired_authorization_data(
    audit_retention INTERVAL DEFAULT INTERVAL '90 days'
) RETURNS TABLE (codes_deleted BIGINT, tokens_deleted BIGINT, consents_deleted BIGINT, audit_deleted BIGINT)
LANGUAGE plpgsql AS $$
DECLARE
    v_codes BIGINT;
    v_tokens BIGINT;
    v_consents BIGINT;
    v_audit BIGINT;
BEGIN
    -- Codes live 60s; anything older than an hour is unambiguously dead.
    DELETE FROM authorization_codes WHERE expires_at < now() - INTERVAL '1 hour';
    GET DIAGNOSTICS v_codes = ROW_COUNT;

    -- Refresh tokens: only deleted after the family's absolute lifetime ceiling (30 days),
    -- with margin. Deleting earlier would destroy the rotation chain reuse detection needs.
    DELETE FROM refresh_tokens WHERE expires_at < now() - INTERVAL '31 days';
    GET DIAGNOSTICS v_tokens = ROW_COUNT;

    DELETE FROM consents WHERE expires_at < now();
    GET DIAGNOSTICS v_consents = ROW_COUNT;

    -- Audit is evidence, so the retention window is a parameter, not a constant.
    DELETE FROM audit_events WHERE occurred_at < now() - audit_retention;
    GET DIAGNOSTICS v_audit = ROW_COUNT;

    RETURN QUERY SELECT v_codes, v_tokens, v_consents, v_audit;
END;
$$;

COMMENT ON FUNCTION purge_expired_authorization_data IS
    'Deletes expired codes, refresh tokens, consents, and old audit events. Called from RetentionScheduler.';
