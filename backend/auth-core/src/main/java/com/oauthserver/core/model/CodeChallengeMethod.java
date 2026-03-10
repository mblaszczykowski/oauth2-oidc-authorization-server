package com.oauthserver.core.model;

/**
 * RFC 7636 also defines "plain", but this server deliberately doesn't accept it (see
 * ADR-0004) — it exists here only so the validation handler can recognize "plain" and
 * consciously reject it with an "unsupported" message, instead of blowing up on an
 * unknown value.
 */
public enum CodeChallengeMethod {
    S256,
    PLAIN;

    public static CodeChallengeMethod fromWireValue(String value) {
        return switch (value) {
            case "S256" -> S256;
            case "plain" -> PLAIN;
            default -> throw new IllegalArgumentException("Unknown code_challenge_method: " + value);
        };
    }
}
