package com.oauthserver.flows;

import com.oauthserver.core.model.User;

import java.time.Instant;

/**
 * Result of checking a username/password pair, independent of what the caller wants to do with
 * it. Sealed for the same reason as
 * {@link com.oauthserver.flows.authorize.LoginOutcome}: the "locked out" vs. "wrong password"
 * distinction must not degenerate into a chain of ifs where a branch can quietly go missing —
 * that is the exact shape of a missing {@code isAuthenticated()} check once found in production.
 */
public sealed interface UserAuthenticationOutcome {

    /**
     * @param at the moment of authentication, captured once here so callers do not each read
     *           the clock again — this is the value that ends up as {@code auth_time} in an ID
     *           Token (OIDC Core §2), and two readings would disagree
     */
    record Authenticated(User user, Instant at) implements UserAuthenticationOutcome {
    }

    /** Wrong username or wrong password — deliberately NOT distinguished (user enumeration). */
    record InvalidCredentials() implements UserAuthenticationOutcome {
    }

    /** Too many failed attempts for this username. */
    record LockedOut() implements UserAuthenticationOutcome {
    }
}
