package com.oauthserver.admin.clients;

/** {@code clientSecret} bywa {@code null} (public client) i jest widoczny TYLKO w tej jednej
 *  odpowiedzi — od tego momentu w bazie istnieje wyłącznie jego hash. */
public record CreatedClientResponse(String clientId, String clientSecret) {
}
