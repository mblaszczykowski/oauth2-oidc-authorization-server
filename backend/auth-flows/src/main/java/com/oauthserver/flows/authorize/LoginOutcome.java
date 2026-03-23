package com.oauthserver.flows.authorize;

import com.oauthserver.core.model.AuthorizationSession;

/**
 * Result of a login attempt in the context of a specific /authorize session. Sealed so the
 * controller is forced to handle every case, rather than the "locked out" vs. "wrong password"
 * distinction living there as a chain of ifs where a branch could quietly go unhandled.
 */
public sealed interface LoginOutcome {

    /** Authenticated; the session is already saved with an associated userId. */
    record Success(AuthorizationSession session) implements LoginOutcome {
    }

    /** Wrong username or wrong password — deliberately NOT distinguished (user enumeration). */
    record InvalidCredentials() implements LoginOutcome {
    }

    /** Too many failed attempts for this username. */
    record LockedOut() implements LoginOutcome {
    }
}
