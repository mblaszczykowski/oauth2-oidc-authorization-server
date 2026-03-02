CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE clients (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id                   VARCHAR(255) NOT NULL UNIQUE,
    client_secret_hash          VARCHAR(255),
    name                        VARCHAR(255) NOT NULL,
    is_confidential             BOOLEAN NOT NULL DEFAULT true,
    redirect_uris               TEXT[] NOT NULL,
    allowed_grant_types         TEXT[] NOT NULL,
    allowed_scopes              TEXT[] NOT NULL,
    token_endpoint_auth_method  VARCHAR(50) NOT NULL DEFAULT 'client_secret_basic',
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(255) NOT NULL UNIQUE,
    email           VARCHAR(255) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    email_verified  BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Authorization code: przechowywany WYŁĄCZNIE jako hash (SHA-256 hex), analogicznie do haseł.
CREATE TABLE authorization_codes (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash               VARCHAR(64) NOT NULL UNIQUE,
    client_id               VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    user_id                 UUID NOT NULL REFERENCES users(id),
    redirect_uri            TEXT NOT NULL,
    scope                   TEXT NOT NULL,
    code_challenge          VARCHAR(128) NOT NULL,
    code_challenge_method   VARCHAR(10) NOT NULL DEFAULT 'S256',
    nonce                   VARCHAR(255),
    used                    BOOLEAN NOT NULL DEFAULT false,
    expires_at              TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_auth_codes_lookup ON authorization_codes(code_hash) WHERE used = false;

-- Refresh token: family_id spina cały łańcuch rotacji -> klucz do reuse detection.
CREATE TABLE refresh_tokens (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash          VARCHAR(64) NOT NULL UNIQUE,
    family_id           UUID NOT NULL,
    parent_token_id     UUID REFERENCES refresh_tokens(id),
    client_id           VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    user_id             UUID NOT NULL REFERENCES users(id),
    scope               TEXT[] NOT NULL,
    issued_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    family_issued_at    TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked             BOOLEAN NOT NULL DEFAULT false,
    revoked_reason      VARCHAR(30)
);
CREATE INDEX idx_refresh_family ON refresh_tokens(family_id);
CREATE INDEX idx_refresh_lookup ON refresh_tokens(token_hash) WHERE revoked = false;

-- Klucze podpisujące JWT. Prywatny klucz szyfrowany AES-GCM kluczem z env/KMS.
CREATE TABLE signing_keys (
    kid             VARCHAR(64) PRIMARY KEY,
    algorithm       VARCHAR(10) NOT NULL,
    public_key_jwk  TEXT NOT NULL,
    private_key_enc BYTEA NOT NULL,
    status          VARCHAR(20) NOT NULL,
    active_from     TIMESTAMPTZ NOT NULL,
    active_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Zapamiętana zgoda użytkownika na scope'y dla danego klienta.
CREATE TABLE consents (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id),
    client_id   VARCHAR(255) NOT NULL REFERENCES clients(client_id),
    scope       TEXT[] NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    UNIQUE (user_id, client_id)
);

-- Audyt zdarzeń bezpieczeństwa -> zasila admin dashboard.
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    event_type  VARCHAR(50) NOT NULL,
    client_id   VARCHAR(255),
    user_id     UUID,
    metadata    JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_occurred ON audit_events(occurred_at DESC);
