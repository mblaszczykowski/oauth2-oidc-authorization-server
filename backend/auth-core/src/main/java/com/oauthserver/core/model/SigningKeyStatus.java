package com.oauthserver.core.model;

/**
 * Cykl życia klucza podpisującego (rotacja kluczy bez przestoju):
 * ACTIVE (podpisuje nowe tokeny + widoczny w JWKS) -> RETIRING (nie podpisuje, ale nadal
 * w JWKS, żeby dało się zweryfikować stare tokeny) -> RETIRED (znika z JWKS).
 */
public enum SigningKeyStatus {
    ACTIVE,
    RETIRING,
    RETIRED
}
