package com.oauthserver.core.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ClientTest {

  private static final Instant NOW = Instant.parse("2026-08-24T12:00:00Z");

  private Client confidentialClient(
      String secretHash, Set<String> redirectUris, Set<GrantType> grantTypes, Set<String> scopes) {
    return new Client(
        "demo-client",
        secretHash,
        "Demo",
        true,
        redirectUris,
        grantTypes,
        scopes,
        TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
        NOW,
        NOW);
  }

  @Test
  void aPublicClientCannotCarryAClientSecretHash() {
    assertThatThrownBy(
            () ->
                new Client(
                    "public-client",
                    "some-hash",
                    "Public",
                    false,
                    Set.of("https://app.example.com/callback"),
                    Set.of(GrantType.AUTHORIZATION_CODE),
                    Set.of("openid"),
                    TokenEndpointAuthMethod.NONE,
                    NOW,
                    NOW))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void aConfidentialClientUsingClientSecretBasicMustHaveASecretHash() {
    assertThatThrownBy(
            () ->
                new Client(
                    "confidential-client",
                    null,
                    "Confidential",
                    true,
                    Set.of("https://app.example.com/callback"),
                    Set.of(GrantType.CLIENT_CREDENTIALS),
                    Set.of("openid"),
                    TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
                    NOW,
                    NOW))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void aConfidentialClientWithoutASecretHashIsAllowedWhenTheAuthMethodIsNone() {

    Client client =
        new Client(
            "confidential-no-secret",
            null,
            "Confidential",
            true,
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("openid"),
            TokenEndpointAuthMethod.NONE,
            NOW,
            NOW);

    assertThat(client.clientSecretHash()).isNull();
  }

  @Test
  void aPublicClientWithNoSecretHashIsConstructedSuccessfully() {
    Client client =
        new Client(
            "public-client",
            null,
            "Public",
            false,
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.AUTHORIZATION_CODE),
            Set.of("openid"),
            TokenEndpointAuthMethod.NONE,
            NOW,
            NOW);

    assertThat(client.confidential()).isFalse();
    assertThat(client.clientSecretHash()).isNull();
  }

  @Test
  void redirectUrisAreDefensivelyCopiedFromTheSourceSet() {
    Set<String> mutableRedirectUris = new HashSet<>(Set.of("https://app.example.com/callback"));
    Client client =
        confidentialClient(
            "hash", mutableRedirectUris, Set.of(GrantType.AUTHORIZATION_CODE), Set.of("openid"));

    mutableRedirectUris.add("https://evil.example.com/callback");

    assertThat(client.redirectUris()).containsExactly("https://app.example.com/callback");
  }

  @Test
  void allowedGrantTypesAreDefensivelyCopiedFromTheSourceSet() {
    Set<GrantType> mutableGrantTypes = new HashSet<>(Set.of(GrantType.CLIENT_CREDENTIALS));
    Client client =
        confidentialClient(
            "hash",
            Set.of("https://app.example.com/callback"),
            mutableGrantTypes,
            Set.of("openid"));

    mutableGrantTypes.add(GrantType.REFRESH_TOKEN);

    assertThat(client.allowedGrantTypes()).containsExactly(GrantType.CLIENT_CREDENTIALS);
  }

  @Test
  void allowedScopesAreDefensivelyCopiedFromTheSourceSet() {
    Set<String> mutableScopes = new HashSet<>(Set.of("openid"));
    Client client =
        confidentialClient(
            "hash",
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            mutableScopes);

    mutableScopes.add("profile");

    assertThat(client.allowedScopes()).containsExactly("openid");
  }

  @Test
  void hasExactRedirectUriRequiresAnExactStringMatch() {
    Client client =
        confidentialClient(
            "hash",
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.AUTHORIZATION_CODE),
            Set.of("openid"));

    assertThat(client.hasExactRedirectUri("https://app.example.com/callback")).isTrue();

    assertThat(client.hasExactRedirectUri("https://app.example.com/callback/extra")).isFalse();
    assertThat(client.hasExactRedirectUri("https://app.example.com/callback/")).isFalse();
  }

  @Test
  void allowsAllScopesRequiresEveryRequestedScopeToBeRegistered() {
    Client client =
        confidentialClient(
            "hash",
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("openid", "profile"));

    assertThat(client.allowsAllScopes(Set.of("openid"))).isTrue();
    assertThat(client.allowsAllScopes(Set.of("openid", "profile"))).isTrue();
    assertThat(client.allowsAllScopes(Set.of("openid", "admin"))).isFalse();
  }

  @Test
  void supportsGrantTypeChecksOnlyTheClientsOwnAllowedGrantTypes() {
    Client client =
        confidentialClient(
            "hash",
            Set.of("https://app.example.com/callback"),
            Set.of(GrantType.CLIENT_CREDENTIALS),
            Set.of("openid"));

    assertThat(client.supportsGrantType(GrantType.CLIENT_CREDENTIALS)).isTrue();
    assertThat(client.supportsGrantType(GrantType.AUTHORIZATION_CODE)).isFalse();
  }
}
