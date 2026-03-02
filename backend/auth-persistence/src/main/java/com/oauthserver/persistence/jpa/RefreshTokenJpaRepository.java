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
     * SELECT ... FOR UPDATE (plan.md §6.4). Jawne {@code @Transactional} (REQUIRED, domyślne) —
     * bez tego Spring Data NIE owija automatycznie własną transakcją customowych metod z @Lock
     * (w przeciwieństwie do bazowych CRUD-owych z SimpleJpaRepository), a PESSIMISTIC_WRITE bez
     * aktywnej transakcji rzuca błąd. Wołane z auth-flows w środku szerszej @Transactional na
     * {@code AbstractTokenFlow.issueTokens()} — REQUIRED poprawnie do niej dołącza, więc blokada
     * trzyma się do końca całego flow, nie tylko tego jednego zapytania.
     */
    @Transactional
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
    // clearAutomatically: bulk UPDATE omija persistence context — bez tego kolejny odczyt w tej
    // samej transakcji (np. findByTokenHashForUpdate na innym tokenie tej rodziny) zwróciłby
    // nieaktualną, wcześniej załadowaną encję zamiast świeżego stanu z bazy.
    @Modifying(clearAutomatically = true)
    @Query("update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.familyId = :familyId and t.revoked = false")
    int revokeFamily(UUID familyId, String reason);
}
