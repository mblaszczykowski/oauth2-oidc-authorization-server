package com.oauthserver.flows;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.RefreshToken;

import java.util.Set;

record RefreshTokenFlowContext(Client client, RefreshToken currentToken, Set<String> scope) {
}
