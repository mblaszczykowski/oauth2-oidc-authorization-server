package com.oauthserver.admin.clients;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.util.Set;

public record CreateClientRequest(
    @NotBlank(message = "name is required") String name,
    boolean confidential,
    @NotEmpty(message = "redirectUris is required for clients using authorization_code")
        Set<String> redirectUris,
    @NotEmpty(message = "grantTypes is required") Set<String> grantTypes,
    @NotEmpty(message = "scopes is required") Set<String> scopes) {}
