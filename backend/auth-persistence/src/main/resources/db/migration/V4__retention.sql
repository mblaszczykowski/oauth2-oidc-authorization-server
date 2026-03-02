-- Nic w systemie nigdy nie usuwało wygasłych wierszy. Najgorszy przypadek to
-- authorization_codes: kod, który wygasł NIEZUŻYTY, nie był nawet oznaczany jako used
-- (predykat `expires_at > now()` w consumeByCodeHash po prostu go pomija), więc rósł
-- w nieskończoność.
--
-- Sprzątanie jest funkcją w bazie, a nie pętlą w aplikacji: to pojedyncze zapytania po
-- indeksie, uruchamiane z harmonogramu pod advisory lockiem (RetentionScheduler).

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
    -- Kody żyją 60 s; wszystko starsze niż godzina jest bezdyskusyjnie martwe.
    DELETE FROM authorization_codes WHERE expires_at < now() - INTERVAL '1 hour';
    GET DIAGNOSTICS v_codes = ROW_COUNT;

    -- Refresh tokeny: usuwamy dopiero po absolutnym suficie życia rodziny (30 dni), z zapasem.
    -- Wcześniejsze kasowanie zniszczyłoby łańcuch rotacji potrzebny do reuse detection.
    DELETE FROM refresh_tokens WHERE expires_at < now() - INTERVAL '31 days';
    GET DIAGNOSTICS v_tokens = ROW_COUNT;

    DELETE FROM consents WHERE expires_at < now();
    GET DIAGNOSTICS v_consents = ROW_COUNT;

    -- Audyt jest dowodem, więc okno retencji jest parametrem, nie stałą.
    DELETE FROM audit_events WHERE occurred_at < now() - audit_retention;
    GET DIAGNOSTICS v_audit = ROW_COUNT;

    RETURN QUERY SELECT v_codes, v_tokens, v_consents, v_audit;
END;
$$;

COMMENT ON FUNCTION purge_expired_authorization_data IS
    'Usuwa wygasłe kody, refresh tokeny, zgody i stare zdarzenia audytu. Wołane z RetentionScheduler.';
