package com.oauthserver.core.model;

public enum RevocationReason {
    /** Standard rotation — the token was exchanged for a successor in the same family. */
    ROTATED,
    /** Someone used a refresh token that had already been rotated -> the whole family falls. */
    REUSE_DETECTED,
    /** The user logged out / withdrew consent. */
    LOGOUT,
    /** Manual revocation by an admin, or via RFC 7009 /token/revoke. */
    ADMIN,
    /** The family's absolute lifetime limit (30 days) was exceeded — a natural end, not an attack. */
    EXPIRED
}
