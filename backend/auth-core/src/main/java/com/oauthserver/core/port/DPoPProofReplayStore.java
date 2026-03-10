package com.oauthserver.core.port;

import java.time.Duration;

/**
 * Remembers the {@code jti} of every DPoP proof (RFC 9449) that has been accepted, so the same
 * proof cannot be presented twice.
 * <p>
 * Without this, a proof is only as good as a bearer token: an attacker who captures one request
 * in full — token and proof together — can replay that exact request for as long as the proof's
 * {@code iat} window allows. The window is deliberately short, which is what keeps this store
 * small: entries only need to outlive the period in which a proof would still be accepted.
 */
public interface DPoPProofReplayStore {

    /**
     * Records the proof and reports whether it was new.
     * <p>
     * One atomic operation rather than a check followed by a write: two concurrent replays of the
     * same proof must not both observe "not seen yet" and both succeed.
     *
     * @return {@code true} if this {@code jti} had not been seen, i.e. the proof may be accepted
     */
    boolean registerIfUnseen(String jwtId, Duration ttl);
}
