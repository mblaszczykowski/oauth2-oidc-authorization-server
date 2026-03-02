package com.oauthserver.flows.authorize;

/**
 * Wynik zatwierdzenia żądania autoryzacji: surowy authorization code do oddania klientowi
 * plus {@code state} do odbicia. {@code rawCode} istnieje tylko tutaj i w odpowiedzi HTTP —
 * w bazie leży wyłącznie jego SHA-256.
 */
public record AuthorizationDecision(String rawCode, String state) {
}
