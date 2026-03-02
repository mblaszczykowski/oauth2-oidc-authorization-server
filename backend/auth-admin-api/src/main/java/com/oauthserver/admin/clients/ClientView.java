package com.oauthserver.admin.clients;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;

import java.time.Instant;
import java.util.Set;

/** DTO do odczytu — celowo bez client_secret_hash, nawet zahaszowany sekret nie powinien
 *  opuszczać serwera przez API panelu admina. */
public record ClientView(
        String clientId,
        String name,
        boolean confidential,
        Set<String> redirectUris,
        Set<GrantType> allowedGrantTypes,
        Set<String> allowedScopes,
        Instant createdAt
) {
    public static ClientView from(Client client) {
        return new ClientView(client.clientId(), client.name(), client.confidential(),
                client.redirectUris(), client.allowedGrantTypes(), client.allowedScopes(), client.createdAt());
    }
}
