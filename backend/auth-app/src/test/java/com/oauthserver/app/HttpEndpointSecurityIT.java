package com.oauthserver.app;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "management.server.port=0")
class HttpEndpointSecurityIT {

  @Container @ServiceConnection
  static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

  @Container
  @ServiceConnection(name = "redis")
  static GenericContainer<?> valkey =
      new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

  @LocalServerPort private int port;

  private final HttpClient http =
      HttpClient.newBuilder()
          .followRedirects(HttpClient.Redirect.NEVER)
          .connectTimeout(Duration.ofSeconds(5))
          .build();

  @Test
  void adminApiRejectsARequestWithNoToken() throws Exception {
    assertThat(get("/admin/clients").statusCode()).isEqualTo(401);
  }

  @Test
  void adminApiCannotBeReachedByPercentEncodingThePath() throws Exception {
    assertThat(get("/%61dmin/clients").statusCode())
        .as("percent-encoded /admin must still hit the admin access filter")
        .isEqualTo(401);
    assertThat(get("/%61%64%6D%69%6E/clients").statusCode())
        .as("fully percent-encoded /admin must still hit the admin access filter")
        .isEqualTo(401);
    assertThat(get("/admin/%63lients").statusCode())
        .as("percent-encoding in a later segment must not matter either")
        .isEqualTo(401);
  }

  @Test
  void rateLimitingAppliesToAPercentEncodedPathToo() throws Exception {
    int lastStatus = 200;
    for (int i = 0; i < 40 && lastStatus != 429; i++) {
      lastStatus = get("/%6Cogin?session=whatever").statusCode();
    }
    assertThat(lastStatus)
        .as("/%%6Cogin decodes to /login, which is rate limited at 20/min")
        .isEqualTo(429);
  }

  @Test
  void postToUserinfoIsNotBlockedByCsrf() throws Exception {
    HttpResponse<String> response =
        send(
            request("/userinfo")
                .header("Authorization", "Bearer not-a-real-token")
                .POST(HttpRequest.BodyPublishers.noBody())
                .build());

    assertThat(response.statusCode())
        .as("POST /userinfo must reach the controller, not be rejected by CSRF")
        .isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).isPresent();
  }

  @Test
  void wrongMethodOnTheTokenEndpointIsMethodNotAllowed() throws Exception {
    HttpResponse<String> response = get("/token");

    assertThat(response.statusCode()).isEqualTo(405);
    assertThat(response.headers().firstValue("Allow")).isPresent();
    assertThat(response.body()).contains("invalid_request");
  }

  @Test
  void discoveryIsServedAtBothWellKnownPaths() throws Exception {
    assertThat(get("/.well-known/openid-configuration").statusCode()).isEqualTo(200);
    assertThat(get("/.well-known/oauth-authorization-server").statusCode()).isEqualTo(200);
  }

  @Test
  void authorizationFormPostReachesProtocolValidationWithoutCsrfCookie() throws Exception {
    HttpResponse<String> response =
        send(
            request("/authorize")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("response_type=code"))
                .build());
    assertThat(response.statusCode()).isEqualTo(400);
  }

  private HttpResponse<String> get(String path) throws IOException, InterruptedException {
    return send(request(path).GET().build());
  }

  private HttpRequest.Builder request(String path) {
    return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .timeout(Duration.ofSeconds(10));
  }

  private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }
}
