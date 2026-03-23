package com.oauthserver.flows;

import com.oauthserver.core.model.Client;

import java.util.Set;

record ClientCredentialsFlowContext(Client client, Set<String> scope) {
}
