package com.oauthserver.admin.clients;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;

import java.util.Set;

/**
 * Bean validation, not bare fields: without {@code @Valid}, a request with a missing field
 * would blow up as an NPE in the {@code Client} constructor or a NOT NULL violation in the
 * database — a 500 instead of a 400, including for {@code POST /admin/clients} with an empty
 * {@code {}} body.
 */
public record CreateClientRequest(
        @NotBlank(message = "name is required")
        String name,

        boolean confidential,

        @NotEmpty(message = "redirectUris is required for clients using authorization_code")
        Set<String> redirectUris,

        @NotEmpty(message = "grantTypes is required")
        Set<String> grantTypes,

        @NotEmpty(message = "scopes is required")
        Set<String> scopes
) {
}
