package com.oauthserver.admin.clients;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;

import java.util.Set;

/**
 * Bean validation, a nie gołe pola: bez {@code @Valid} żądanie z brakującym polem leciało
 * NPE w konstruktorze {@code Client} albo naruszeniem NOT NULL w bazie — czyli 500 zamiast
 * 400. {@code POST /admin/clients} z pustym ciałem {@code {}} był 500-tką.
 */
public record CreateClientRequest(
        @NotBlank(message = "name jest wymagane")
        String name,

        boolean confidential,

        @NotEmpty(message = "redirectUris jest wymagane dla klientów używających authorization_code")
        Set<String> redirectUris,

        @NotEmpty(message = "grantTypes jest wymagane")
        Set<String> grantTypes,

        @NotEmpty(message = "scopes jest wymagane")
        Set<String> scopes
) {
}
