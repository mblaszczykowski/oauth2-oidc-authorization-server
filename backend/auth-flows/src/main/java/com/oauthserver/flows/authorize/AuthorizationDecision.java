package com.oauthserver.flows.authorize;

/**
 * Result of approving an authorization request: the raw authorization code to hand back to
 * the client, plus the {@code state} to echo. {@code rawCode} exists only here and in the HTTP
 * response — the store only ever holds its SHA-256.
 */
public record AuthorizationDecision(String rawCode, String state) {
}
