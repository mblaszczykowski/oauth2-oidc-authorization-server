package com.oauthserver.flows;

import com.oauthserver.core.model.RefreshToken;

/** {@code rawValue} to jedyny moment, kiedy surowa wartość refresh tokena istnieje poza
 *  przeglądarką/klientem — zaraz po tym trafia do odpowiedzi HTTP i znika, w bazie jest już
 *  tylko hash ({@link RefreshToken#tokenHash()}). */
record IssuedRefreshToken(String rawValue, RefreshToken stored) {
}
