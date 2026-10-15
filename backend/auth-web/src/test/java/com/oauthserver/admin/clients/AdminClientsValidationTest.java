package com.oauthserver.admin.clients;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

import com.oauthserver.core.port.*;
import com.oauthserver.web.error.OAuthExceptionHandler;
import jakarta.validation.Validation;
import java.time.Clock;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class AdminClientsValidationTest {
  private Set<jakarta.validation.ConstraintViolation<CreateClientRequest>> validate(
      boolean confidential, Set<String> redirects, Set<String> grants) {
    try (var factory = Validation.buildDefaultValidatorFactory()) {
      return factory
          .getValidator()
          .validate(
              new CreateClientRequest("app", confidential, redirects, grants, Set.of("openid")));
    }
  }

  @Test
  void redirectsAreConditionalAndValidated() {
    assertThat(validate(true, Set.of(), Set.of("client_credentials"))).isEmpty();
    assertThat(validate(false, Set.of(), Set.of("urn:ietf:params:oauth:grant-type:device_code")))
        .isEmpty();
    assertThat(validate(false, Set.of(), Set.of("authorization_code"))).isNotEmpty();
    for (String uri :
        new String[] {
          "/relative",
          "https://app/cb#fragment",
          "javascript:alert(1)",
          "https://user@app/cb",
          "http://remote.example/cb"
        })
      assertThat(validate(false, Set.of(uri), Set.of("authorization_code"))).as(uri).isNotEmpty();
    assertThat(
            validate(
                false,
                Set.of(
                    "https://app.example/cb",
                    "http://127.0.0.1:1234/cb",
                    "com.example.app:/callback"),
                Set.of("authorization_code")))
        .isEmpty();
  }

  @Test
  void rejectsPublicMachineClient() {
    assertThat(validate(false, Set.of(), Set.of("client_credentials"))).isNotEmpty();
  }

  @Test
  void invalidMetadataAndMissingResourceKeepClientErrorStatus() throws Exception {
    var mvc =
        MockMvcBuilders.standaloneSetup(
                new AdminClientsController(
                    mock(ClientRepository.class), mock(SecretVerifier.class), Clock.systemUTC()))
            .setControllerAdvice(new OAuthExceptionHandler())
            .build();
    assertThat(mvc.perform(delete("/admin/clients/missing")).andReturn().getResponse().getStatus())
        .isEqualTo(404);
    assertThat(
            mvc.perform(
                    post("/admin/clients")
                        .contentType("application/json")
                        .content(
                            "{\"name\":\"\",\"redirectUris\":[],\"grantTypes\":[\"client_credentials\"],\"scopes\":[\"openid\"]}"))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(400);
    assertThat(
            mvc.perform(post("/admin/clients").contentType("text/plain").content("invalid"))
                .andReturn()
                .getResponse()
                .getStatus())
        .isEqualTo(415);
  }
}
