package com.oauthserver.core.model;

import java.time.Instant;

/**
 * {@code publicKeyJwk} i {@code privateKeyEncrypted} są celowo typu String/byte[] (opaque) —
 * auth-core nie zna Nimbus JOSE+JWT ani formatu szyfrowania, to szczegół auth-jwt. Encja
 * istnieje tu tylko po to, żeby zdefiniować kontrakt repozytorium bez wycieku zależności.
 */
// Uwaga: privateKeyEncrypted to byte[], więc wygenerowane equals/hashCode porównują REFERENCJĘ
// tablicy, nie zawartość. Świadomie NIE nadpisujemy ich: te obiekty nigdy nie trafiają do
// Setów/Map ani nie są porównywane (grep potwierdza), a ręczne equals nad materiałem klucza
// kusiłoby do porównań w czasie zależnym od danych. Tożsamość klucza to `kid`.
public record SigningKey(
        String kid,
        SigningAlgorithm algorithm,
        String publicKeyJwk,
        byte[] privateKeyEncrypted,
        SigningKeyStatus status,
        Instant activeFrom,
        Instant activeUntil,
        Instant createdAt
) {

    public boolean isValidForVerification() {
        return status == SigningKeyStatus.ACTIVE || status == SigningKeyStatus.RETIRING;
    }

    public boolean isValidForSigning() {
        return status == SigningKeyStatus.ACTIVE;
    }
}
