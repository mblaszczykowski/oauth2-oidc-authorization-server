package com.oauthserver.admin.clients;

import java.util.Set;

public record CreateClientRequest(
        String name,
        boolean confidential,
        Set<String> redirectUris,
        Set<String> grantTypes,
        Set<String> scopes
) {
}
