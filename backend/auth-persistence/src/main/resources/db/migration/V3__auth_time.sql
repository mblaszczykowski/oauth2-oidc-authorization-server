-- OIDC Core §2 i §12.2: auth_time to moment UWIERZYTELNIENIA użytkownika, nie moment wydania
-- tokena. Wcześniej TokenController przekazywał po prostu clock.instant(), więc claim niósł
-- zerową informację — a przy grancie refresh_token skakał do przodu przy każdym odświeżeniu,
-- co pozwalało trzymać RP egzekwujący max_age w stanie "świeżo uwierzytelniony" bez końca.

ALTER TABLE authorization_codes ADD COLUMN auth_time TIMESTAMPTZ;
ALTER TABLE refresh_tokens ADD COLUMN auth_time TIMESTAMPTZ;

-- Istniejące wiersze: najlepsze dostępne przybliżenie to moment ich powstania.
UPDATE authorization_codes SET auth_time = created_at WHERE auth_time IS NULL;
UPDATE refresh_tokens SET auth_time = issued_at WHERE auth_time IS NULL;

ALTER TABLE authorization_codes ALTER COLUMN auth_time SET NOT NULL;
ALTER TABLE refresh_tokens ALTER COLUMN auth_time SET NOT NULL;
