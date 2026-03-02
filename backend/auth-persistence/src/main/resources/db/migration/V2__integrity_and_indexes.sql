-- Poprawki integralności i indeksów znalezione podczas audytu.

-- 1. DOKŁADNIE JEDEN aktywny klucz podpisujący.
--    rotate() robiło save(nowy ACTIVE) i updateStatus(stary -> RETIRING) jako dwie niezależne
--    transakcje. Awaria między nimi (albo druga instancja robiąca to samo) zostawiała dwa
--    klucze ACTIVE na stałe: rotate() degraduje dokładnie jeden, więc populacja ACTIVE już
--    nigdy nie malała i rotacja po cichu przestawała cokolwiek osiągać.
--    Częściowy indeks unikalny sprawia, że przegrany wyścigu dostaje błąd zamiast duplikatu.
CREATE UNIQUE INDEX idx_signing_keys_single_active
    ON signing_keys ((true)) WHERE status = 'ACTIVE';

-- 2. Zachowanie ON DELETE dla kluczy obcych.
--    Wszystkie FK były NO ACTION, więc klient, który kiedykolwiek wydał kod lub token, był
--    nieusuwalny — DELETE /admin/clients wywracał się na constraincie.
ALTER TABLE authorization_codes DROP CONSTRAINT authorization_codes_client_id_fkey;
ALTER TABLE authorization_codes ADD CONSTRAINT authorization_codes_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE authorization_codes DROP CONSTRAINT authorization_codes_user_id_fkey;
ALTER TABLE authorization_codes ADD CONSTRAINT authorization_codes_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_client_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_user_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

-- parent_token_id: SET NULL, nie CASCADE. Łańcuch rotacji jest historią, a nie własnością —
-- skasowanie przodka nie powinno kasować następców.
ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_parent_token_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_parent_token_id_fkey
    FOREIGN KEY (parent_token_id) REFERENCES refresh_tokens(id) ON DELETE SET NULL;

ALTER TABLE consents DROP CONSTRAINT consents_client_id_fkey;
ALTER TABLE consents ADD CONSTRAINT consents_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE consents DROP CONSTRAINT consents_user_id_fkey;
ALTER TABLE consents ADD CONSTRAINT consents_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

-- 3. Indeksy na kolumnach FK.
--    Postgres NIE zakłada ich automatycznie na stronie odwołującej się, więc każde usunięcie
--    rodzica robiło pełny skan każdej tabeli dziecka. Te same indeksy obsługują czyszczenie
--    danych (V2 punkt 5).
CREATE INDEX idx_codes_client ON authorization_codes(client_id);
CREATE INDEX idx_codes_user ON authorization_codes(user_id);
CREATE INDEX idx_codes_expires ON authorization_codes(expires_at);
CREATE INDEX idx_refresh_client ON refresh_tokens(client_id);
CREATE INDEX idx_refresh_user ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_parent ON refresh_tokens(parent_token_id);
CREATE INDEX idx_refresh_expires ON refresh_tokens(expires_at);
CREATE INDEX idx_consents_client ON consents(client_id);

-- 4. Usunięcie zbędnych indeksów częściowych.
--    Obie kolumny mają już UNIQUE, czyli unikalny indeks btree. Zapytanie równościowe na
--    kolumnie unikalnej nie zyskuje nic na dodatkowym indeksie częściowym — a idx_refresh_lookup
--    był wręcz NIEUŻYWALNY: obie metody wyszukujące pytają `WHERE token_hash = ?` bez predykatu
--    `revoked = false`, więc planner nie mógł go użyć. Zostawał sam koszt zapisu na najgorętszej
--    ścieżce insertu.
DROP INDEX idx_auth_codes_lookup;
DROP INDEX idx_refresh_lookup;

-- 5. Deterministyczny wybór klucza podpisującego.
--    findFirstByStatus nie miał ORDER BY, więc przy dwóch kluczach ACTIVE to, który podpisuje,
--    zależało od kolejności zwracanej przez Postgresa.
CREATE INDEX idx_signing_keys_status_active_from ON signing_keys(status, active_from DESC);
