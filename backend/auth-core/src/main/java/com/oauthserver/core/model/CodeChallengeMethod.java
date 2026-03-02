package com.oauthserver.core.model;

/**
 * RFC 7636 zna też "plain", ale ten serwer go celowo nie akceptuje (patrz ADR-0004) —
 * istnieje tu wyłącznie po to, żeby handler walidacji mógł rozpoznać "plain" i świadomie
 * odrzucić je komunikatem "unsupported", zamiast wybuchać na nieznanej wartości.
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
