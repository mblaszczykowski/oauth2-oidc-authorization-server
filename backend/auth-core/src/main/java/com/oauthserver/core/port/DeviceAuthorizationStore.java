package com.oauthserver.core.port;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Short-lived storage for RFC 8628 device authorizations, backed by Valkey (keys
 * {@code device_auth:{device_code_hash}} and the {@code device_user_code:{user_code}} index) —
 * the same reasoning as {@link AuthorizationSessionStore} and
 * {@link PushedAuthorizationRequestStore}: minutes-long state that must never survive a restart.
 * <p>
 * Nothing here is transactional in the {@code @Transactional} sense (ADR-0005), and that is the
 * point rather than an omission: {@link #registerPoll} and {@link #consume} are both called from
 * inside {@code AbstractTokenFlow.issueTokens()}, which is {@code @Transactional} and which
 * rejects most polls with an exception. A poll that was recorded and then rolled back would
 * never throttle anybody — the client would be handed {@code slow_down} and simultaneously have
 * the evidence of its own poll erased. Valkey is outside the JDBC transaction, so these writes
 * survive the rejection they caused, which is exactly what ADR-0005 achieves with
 * {@code REQUIRES_NEW} on the Postgres side.
 */
public interface DeviceAuthorizationStore {

    /**
     * Stores a brand-new device authorization and claims its user code.
     *
     * @return {@code false} when the user code is already taken by a live authorization. User
     *         codes are only ~34 bits (8 characters from a 20-symbol alphabet), so a collision
     *         is rare but not negligible, and two authorizations sharing one code would let the
     *         wrong device be approved. The caller retries with a fresh code.
     */
    boolean create(DeviceAuthorization authorization, Duration ttl);

    /**
     * Overwrites an existing authorization — sign-in, approval, denial.
     *
     * @param ttl the REMAINING lifetime, not a fresh one: approving must not extend a device
     *            code past the expiry the client was promised in {@code expires_in}
     */
    void update(DeviceAuthorization authorization, Duration ttl);

    Optional<DeviceAuthorization> findByDeviceCodeHash(String deviceCodeHash);

    /** @param userCode already normalized (upper-case, no separator) by the caller */
    Optional<DeviceAuthorization> findByUserCode(String userCode);

    /**
     * Atomically fetches and removes the authorization.
     * <p>
     * RFC 8628 §3.5 makes a device code single-use on success. Read-then-delete would let two
     * concurrent polls both observe an approved authorization and both mint a token family, so
     * the removal has to be part of the read — the same reasoning as
     * {@link PushedAuthorizationRequestStore#consume} and
     * {@link AuthorizationCodeRepository#consumeByCodeHash}.
     * <p>
     * Deliberately unconditional: the caller only reaches it once it has established that the
     * authorization is approved. Making it "delete if approved" would need a Lua script, and
     * would buy nothing — the loser of the race sees {@link Optional#empty()} either way.
     */
    Optional<DeviceAuthorization> consume(String deviceCodeHash);

    /**
     * Records a poll and answers whether it came too fast, atomically.
     * <p>
     * Comparing {@code now - lastPolledAt} in the caller would be read-then-decide: two polls
     * arriving together would both read the same stale timestamp and both be allowed, which is
     * precisely the flooding {@code interval} exists to stop.
     */
    DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now);
}
