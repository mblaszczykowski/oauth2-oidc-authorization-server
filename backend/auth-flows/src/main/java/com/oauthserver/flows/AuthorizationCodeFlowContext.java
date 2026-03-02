package com.oauthserver.flows;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;

record AuthorizationCodeFlowContext(Client client, AuthorizationCode code) {
}
