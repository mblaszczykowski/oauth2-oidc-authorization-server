package com.oauthserver.flows;

import com.oauthserver.core.model.RefreshToken;

/** {@code rawValue} is the only moment the raw refresh token value exists outside the
 *  browser/client — right after this it goes into the HTTP response and disappears; the
 *  store already only has the hash ({@link RefreshToken#tokenHash()}). */
record IssuedRefreshToken(String rawValue, RefreshToken stored) {
}
