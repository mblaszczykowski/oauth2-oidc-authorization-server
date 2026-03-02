package com.oauthserver.core.model;

public enum RevocationReason {
    /** Standardowa rotacja — token wymieniony na następcę w tej samej rodzinie. */
    ROTATED,
    /** Ktoś użył refresh tokena, który już był wcześniej zrotowany -> cała rodzina pada. */
    REUSE_DETECTED,
    /** Użytkownik wylogował się / cofnął zgodę. */
    LOGOUT,
    /** Ręczna rewokacja przez admina lub RFC 7009 /token/revoke. */
    ADMIN,
    /** Przekroczony absolutny limit życia rodziny (30 dni) — naturalny koniec, nie atak. */
    EXPIRED
}
