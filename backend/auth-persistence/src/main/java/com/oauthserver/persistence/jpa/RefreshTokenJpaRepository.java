package com.oauthserver.persistence.jpa;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

interface RefreshTokenJpaRepository extends JpaRepository<RefreshTokenEntity, UUID> {

    /**
     * SELECT ... FOR UPDATE. Propagation MANDATORY, nie REQUIRED: przy REQUIRED wywołanie bez
     * aktywnej transakcji otwierało własną i NATYCHMIAST ją commitowało, zwalniając blokadę
     * jeszcze przed powrotem z metody — kontrakt "blokada trzyma się do końca transakcji
     * wołającego" cichutko przestawał obowiązywać (potwierdzone empirycznie: bez otaczającej
     * transakcji konkurencyjny UPDATE przechodził od razu). MANDATORY zamienia to ciche
     * naruszenie kontraktu w głośny błąd. Produkcyjnie wołane z {@code issueTokens()}, które
     * jest @Transactional, więc blokada trzyma się do końca całego flow.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select t from RefreshTokenEntity t where t.tokenHash = :tokenHash")
    Optional<RefreshTokenEntity> findByTokenHashForUpdate(String tokenHash);

    /** Bez blokady — do RFC 7009 /token/revoke, gdzie zaraz potem wołamy revokeFamily
     *  (REQUIRES_NEW); trzymanie tu locka spowodowałoby zakleszczenie z tamtą transakcją. */
    Optional<RefreshTokenEntity> findByTokenHash(String tokenHash);

    /**
     * REQUIRES_NEW jest tu krytyczne: reuse detection woła to i zaraz potem rzuca
     * OAuthException, żeby odrzucić request — a wyjątek RuntimeException domyślnie robi
     * ROLLBACK całej otaczającej transakcji z {@code issueTokens()}. Bez własnej, niezależnej
     * transakcji unieważnienie rodziny tokenów zostałoby cofnięte w tym samym momencie, w
     * którym miało zadziałać (plan.md §6.4) — odkryte empirycznie przy ręcznym teście flow.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    // clearAutomatically czyści persistence context TEJ (wewnętrznej) transakcji. Zewnętrzna ma
    // własny EntityManager i jej kontekst pozostaje nietknięty — flaga jest tu nieszkodliwa, ale
    // NIE chroni wołającego przed odczytem nieaktualnej encji.
    @Modifying(clearAutomatically = true)
    // UWAGA: predykat `and t.revoked = false` jest NOŚNY DLA BEZPIECZEŃSTWA BLOKAD, nie jest
    // optymalizacją. RefreshTokenFlow woła tę metodę trzymając SELECT ... FOR UPDATE na
    // odzyskanym tokenie; ten wiersz ma revoked = true, więc predykat wyklucza go, zanim Postgres
    // spróbuje go zablokować. Usunięcie predykatu = transakcja wewnętrzna czeka na blokadę
    // trzymaną przez własną transakcję zewnętrzną. Postgres NIE wykryje tego jako deadlocku
    // (w grafie blokad widać tylko jednego oczekującego), więc żądanie wisi aż do lock_timeout
    // (skonfigurowanego w application.yml — patrz ADR-0005).
    @Query("update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.familyId = :familyId and t.revoked = false")
    int revokeFamily(UUID familyId, String reason);

    /**
     * Rewokacja pojedynczego tokena w NIEZALEŻNEJ transakcji — dla ścieżek, które zaraz potem
     * odrzucają żądanie wyjątkiem (absolutny limit życia rodziny w RefreshTokenFlow). Zwykłe
     * markRevoked() dołącza do transakcji wołającego i zostaje cofnięte razem z nią, więc token
     * po przekroczeniu limitu nigdy nie był faktycznie oznaczany jako EXPIRED
     * (potwierdzone empirycznie: revoked_after_rollback=false). Patrz ADR-0005.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Modifying
    @Query("update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.id = :id and t.revoked = false")
    int revokeIndependently(UUID id, String reason);
}
