package com.oauthserver.core.model;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;

/**
 * RFC 8628 — the state shared between a device that cannot show a browser and the user who
 * authorizes it on a second screen. Lives entirely in Valkey, TTL-bound, for the same reason
 * as {@link AuthorizationSession}: it is measured in minutes and must never outlive a restart.
 * <p>
 * This record doubles as the device flow's <em>authenticated session</em>: {@code userId} /
 * {@code authenticatedAt} / {@link #isAuthenticated()} are the same three members
 * {@link AuthorizationSession} carries, and the verification page checks them exactly the way
 * {@code ConsentController} does. It is deliberately NOT an {@code AuthorizationSession}: that
 * record requires a {@code redirect_uri} and a PKCE challenge, which this grant has neither
 * of, and a fabricated one would be reachable at {@code /consent}, where it would mint an
 * authorization code and 302 to whatever we had invented as its {@code redirect_uri}.
 * <p>
 * Only the SHA-256 of the device code is held here — the raw value exists once, in the
 * response to {@code POST /device_authorization}. Same reasoning as
 * {@code AuthorizationCodeIssuer}: a dump of the store must not yield usable credentials.
 */
public record DeviceAuthorization(
        String deviceCodeHash,
        /** Normalized (upper-case, no separator) — the display form with its dash is produced
         *  at the edge, so the store only ever sees one spelling of a given code. */
        String userCode,
        String clientId,
        Set<String> requestedScope,
        DeviceAuthorizationStatus status,
        /** {@code null} until the user signs in on the verification page. */
        UUID userId,
        /** The moment the user actually authenticated — the source of the {@code auth_time}
         *  claim in the ID Token, exactly as on {@link AuthorizationSession}. */
        Instant authenticatedAt,
        /** High-entropy handle handed to the browser when the user signs in, and required back
         *  on the approve/deny POST. The user code is short enough to be read off a TV screen
         *  (~34 bits); without this, anyone who obtained it could POST the approval for a
         *  session someone else had just authenticated. Same role as the {@code session}
         *  hidden field on {@code /login} and {@code /consent}. */
        String verificationHandle,
        /** Minimum seconds between polls (RFC 8628 §3.5). Grows by 5s every time the client
         *  polls too fast, so it is state, not configuration. */
        Duration interval,
        /** {@code null} until the first poll. */
        Instant lastPolledAt,
        Instant createdAt,
        Instant expiresAt
) {

    public DeviceAuthorization {
        requestedScope = Set.copyOf(requestedScope);
        // Truncated to whole seconds because that is the only resolution the wire format has
        // (RFC 8628 §3.2 sends `interval` as a number of seconds) and the only one the store
        // round-trips. Keeping sub-second precision here would make an equality assertion on a
        // saved-then-loaded record fail for no reason a reader could see.
        interval = interval.truncatedTo(ChronoUnit.SECONDS);
    }

    public boolean isAuthenticated() {
        return userId != null;
    }

    /** Belt and braces alongside the Valkey TTL — an entry Valkey has not evicted yet is still expired. */
    public boolean isExpired(Instant now) {
        return !expiresAt.isAfter(now);
    }

    public DeviceAuthorization withAuthenticatedUser(UUID authenticatedUserId, Instant authenticatedInstant,
                                                      String handle) {
        return new DeviceAuthorization(deviceCodeHash, userCode, clientId, requestedScope, status,
                authenticatedUserId, authenticatedInstant, handle, interval, lastPolledAt, createdAt, expiresAt);
    }

    public DeviceAuthorization withStatus(DeviceAuthorizationStatus newStatus) {
        return new DeviceAuthorization(deviceCodeHash, userCode, clientId, requestedScope, newStatus,
                userId, authenticatedAt, verificationHandle, interval, lastPolledAt, createdAt, expiresAt);
    }
}
