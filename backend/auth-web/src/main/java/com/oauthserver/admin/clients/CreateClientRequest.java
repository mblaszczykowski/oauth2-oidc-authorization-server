package com.oauthserver.admin.clients;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.util.Locale;
import java.util.Set;

public record CreateClientRequest(
    @NotBlank(message = "name is required") @Size(max = 255) String name,
    boolean confidential,
    @NotNull @Size(max = 20) Set<@NotBlank @Size(max = 2048) String> redirectUris,
    @NotEmpty @Size(max = 4) Set<@NotBlank String> grantTypes,
    @NotEmpty @Size(max = 50)
        Set<@NotBlank @Size(max = 128) @Pattern(regexp = "[\\x21\\x23-\\x5B\\x5D-\\x7E]+") String>
            scopes) {

  @AssertTrue(message = "Invalid grant types, client authentication, or redirect URIs")
  public boolean isMetadataValid() {
    if (redirectUris == null || grantTypes == null) return false;
    Set<String> supported =
        Set.of(
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code");
    if (!supported.containsAll(grantTypes)) return false;
    if (!confidential && grantTypes.contains("client_credentials")) return false;
    if (grantTypes.contains("authorization_code") && redirectUris.isEmpty()) return false;
    return redirectUris.stream().allMatch(CreateClientRequest::validRedirect);
  }

  private static boolean validRedirect(String value) {
    if (value == null || value.isBlank() || value.length() > 2048) return false;
    try {
      URI uri = URI.create(value);
      if (!uri.isAbsolute() || uri.getRawFragment() != null || uri.getRawUserInfo() != null)
        return false;
      String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
      if ("https".equals(scheme)) return uri.getHost() != null;
      if ("http".equals(scheme)) {
        return Set.of("localhost", "127.0.0.1", "[::1]", "::1")
            .contains(uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT));
      }
      // Native application schemes must be based on a domain controlled by the app publisher.
      return scheme.contains(".")
          && !uri.isOpaque()
          && uri.getRawPath() != null
          && uri.getRawPath().startsWith("/");
    } catch (IllegalArgumentException | NullPointerException e) {
      return false;
    }
  }
}
