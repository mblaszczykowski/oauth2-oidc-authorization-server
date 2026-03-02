package com.oauthserver.core.port;

import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SigningKeyRepository {
    SigningKey save(SigningKey key);

    Optional<SigningKey> findByKid(String kid);

    Optional<SigningKey> findActiveSigningKey();

    /** ACTIVE + RETIRING — wszystko, co może jeszcze weryfikować podpis (JWKS, rotacja kluczy bez przestoju). */
    List<SigningKey> findAllValidForVerification();

    /** {@code activeUntil} może być {@code null} (np. przy statusie ACTIVE). */
    void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil);

    /**
     * ATOMOWO: degraduje bieżący klucz ACTIVE do RETIRING i wstawia nowy jako ACTIVE.
     * <p>
     * Jako dwa osobne zapisy było to niebezpieczne: awaria między nimi (albo druga instancja
     * robiąca to samo) zostawiała dwa klucze ACTIVE na stałe, bo rotacja degraduje dokładnie
     * jeden — populacja ACTIVE nigdy nie malała i rotacja przestawała cokolwiek osiągać.
     * Baza dodatkowo wymusza niezmiennik częściowym indeksem unikalnym, więc przegrany wyścigu
     * dostaje błąd zamiast po cichu tworzyć duplikat.
     *
     * @return zapisany nowy klucz aktywny
     */
    SigningKey rotateTo(SigningKey newActiveKey, Instant retiringUntil);
}
