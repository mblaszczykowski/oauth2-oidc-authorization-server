package com.oauthserver.admin.clients;

/** {@code clientSecret} may be {@code null} (public client) and is visible ONLY in this one
 *  response — from this point on, only its hash exists in the database. */
public record CreatedClientResponse(String clientId, String clientSecret) {
}
