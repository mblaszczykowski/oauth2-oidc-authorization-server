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
     * SELECT ... FOR UPDATE. Propagation MANDATORY, not REQUIRED: with REQUIRED, a call with
     * no active transaction would open its own and commit it IMMEDIATELY, releasing the lock
     * before the method even returned — the contract "the lock is held until the caller's
     * transaction ends" silently stopped holding (confirmed empirically: without a surrounding
     * transaction, a concurrent UPDATE went through right away). MANDATORY turns that silent
     * contract violation into a loud error. In production this is called from
     * {@code issueTokens()}, which is @Transactional, so the lock is held for the whole flow.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select t from RefreshTokenEntity t where t.tokenHash = :tokenHash")
    Optional<RefreshTokenEntity> findByTokenHashForUpdate(String tokenHash);

    /** No lock — for RFC 7009 /token/revoke, where we immediately call revokeFamily
     *  (REQUIRES_NEW) right after; holding a lock here would deadlock against that transaction. */
    Optional<RefreshTokenEntity> findByTokenHash(String tokenHash);

    /**
     * REQUIRES_NEW is critical here: reuse detection calls this and immediately throws
     * OAuthException to reject the request — and a RuntimeException by default ROLLS BACK the
     * whole surrounding transaction from {@code issueTokens()}. Without its own, independent
     * transaction, the token family's invalidation would be undone at the exact moment it was
     * supposed to take effect (ADR-0002) — discovered empirically during manual flow testing.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    // clearAutomatically clears the persistence context of THIS (inner) transaction. The outer
    // transaction has its own EntityManager and its context stays untouched — the flag is
    // harmless here, but it does NOT protect the caller from reading a stale entity.
    @Modifying(clearAutomatically = true)
    // NOTE: the `and t.revoked = false` predicate is LOAD-BEARING FOR LOCK SAFETY, not an
    // optimization. RefreshTokenFlow calls this method while holding a SELECT ... FOR UPDATE on
    // the retrieved token; that row has revoked = true, so the predicate excludes it before
    // Postgres tries to lock it. Removing the predicate = the inner transaction waits on a lock
    // held by its own outer transaction. Postgres will NOT detect this as a deadlock (the lock
    // graph only shows a single waiter), so the request hangs until lock_timeout (configured in
    // application.yml — see ADR-0005).
    @Query("update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.familyId = :familyId and t.revoked = false")
    int revokeFamily(UUID familyId, String reason);

    /**
     * Revoke a single token in an INDEPENDENT transaction — for paths that immediately reject
     * the request with an exception right afterward (the family's absolute lifetime limit in
     * RefreshTokenFlow). Plain markRevoked() joins the caller's transaction and gets rolled
     * back along with it, so a token that exceeded the limit was never actually marked EXPIRED
     * (confirmed empirically: revoked_after_rollback=false). See ADR-0005.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Modifying
    @Query("update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.id = :id and t.revoked = false")
    int revokeIndependently(UUID id, String reason);
}
