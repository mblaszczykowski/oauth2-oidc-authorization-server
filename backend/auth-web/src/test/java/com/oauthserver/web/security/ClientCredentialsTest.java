package com.oauthserver.web.security;

import static org.assertj.core.api.Assertions.*;

import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class ClientCredentialsTest {
  private String basic(String value) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  @Test
  void identifiesEachAuthenticationMethod() {
    assertThat(ClientCredentials.resolve(basic("client:secret"), null, null).authMethod())
        .isEqualTo(TokenEndpointAuthMethod.CLIENT_SECRET_BASIC);
    assertThat(ClientCredentials.resolve(null, "client", "secret").authMethod())
        .isEqualTo(TokenEndpointAuthMethod.CLIENT_SECRET_POST);
    assertThat(ClientCredentials.resolve(null, "client", null).authMethod())
        .isEqualTo(TokenEndpointAuthMethod.NONE);
  }

  @Test
  void rejectsMalformedOrAmbiguousCredentials() {
    for (String header :
        new String[] {
          "Basic not-base64", basic("no-separator"), basic("%XX:secret"), "Bearer token"
        }) {
      assertThatThrownBy(() -> ClientCredentials.resolve(header, "client", "secret"))
          .isInstanceOf(OAuthException.class);
    }
    assertThatThrownBy(() -> ClientCredentials.resolve(basic("client:secret"), "client", "secret"))
        .isInstanceOf(OAuthException.class);
    assertThatThrownBy(() -> ClientCredentials.resolve(basic("client:secret"), "other", null))
        .isInstanceOf(OAuthException.class);
  }
}
