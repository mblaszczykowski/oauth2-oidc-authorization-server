package com.oauthserver.flows;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;

/**
 * {@code dpopKeyThumbprint} is the RFC 9449 {@code cnf.jkt} this grant's tokens must be bound to,
 * or {@code null} for an ordinary bearer token. It is carried on the context rather than read
 * from the {@link TokenRequest} inside {@code buildTokens}, because the context is precisely
 * "everything resolveGrant established that building the tokens depends on".
 */
record AuthorizationCodeFlowContext(Client client, AuthorizationCode code, String dpopKeyThumbprint) {
}
