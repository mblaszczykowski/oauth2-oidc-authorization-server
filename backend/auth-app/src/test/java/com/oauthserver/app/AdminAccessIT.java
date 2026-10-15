package com.oauthserver.app;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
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
    properties = {"oauth.demo-data-enabled=true", "management.server.port=0"})
class AdminAccessIT {

  private static final String CONSOLE_CLIENT = "console-client";
  private static final String CONSOLE_REDIRECT_URI = "http://localhost:5173/callback";
  private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

  private static final Pattern CSRF_FIELD = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");
  private static final Pattern CODE_PARAM = Pattern.compile("[?&]code=([^&]+)");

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
  void theAdminApiRejectsARequestWithNoToken() throws Exception {
    HttpResponse<String> response = get("/admin/clients", null);

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).isPresent();
  }

  @Test
  void theAdminApiCannotBeReachedByPercentEncodingThePath() throws Exception {
    assertThat(get("/%61dmin/clients", null).statusCode()).isEqualTo(401);
  }

  @Test
  void anAdministratorWithTheAdminScopeReachesTheAdminApi() throws Exception {
    String token = signInAndGetToken("admin", "admin1234", "openid admin");

    HttpResponse<String> response = get("/admin/clients", token);

    assertThat(response.statusCode()).as("body was: %s", response.body()).isEqualTo(200);
    assertThat(response.body()).contains(CONSOLE_CLIENT);
  }

  @Test
  void anOrdinaryUserIsRefusedEvenWithAnAdminScopedToken() throws Exception {

    String token = signInAndGetToken("demo", "demo1234", "openid admin");

    HttpResponse<String> response = get("/admin/clients", token);

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.body()).contains("not an administrator");
  }

  @Test
  void anAdministratorIsRefusedWithoutTheAdminScope() throws Exception {
    String token = signInAndGetToken("admin", "admin1234", "openid");

    HttpResponse<String> response = get("/admin/clients", token);

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.body()).contains("admin scope");
  }

  @Test
  void anIdTokenIsNotAcceptedInPlaceOfAnAccessToken() throws Exception {

    String idToken = signInAndGetIdToken("admin", "admin1234", "openid admin");

    assertThat(get("/admin/clients", idToken).statusCode()).isEqualTo(401);
  }

  private String signInAndGetToken(String username, String password, String scope)
      throws Exception {
    return jsonField(exchangeCode(authorizationCodeFor(username, password, scope)), "access_token");
  }

  private String signInAndGetIdToken(String username, String password, String scope)
      throws Exception {
    return jsonField(exchangeCode(authorizationCodeFor(username, password, scope)), "id_token");
  }

  private String authorizationCodeFor(String username, String password, String scope)
      throws Exception {
    HttpResponse<String> authorize =
        get(
            "/authorize"
                + "?client_id="
                + CONSOLE_CLIENT
                + "&redirect_uri="
                + URLEncoder.encode(CONSOLE_REDIRECT_URI, StandardCharsets.UTF_8)
                + "&response_type=code&state=xyz"
                + "&scope="
                + URLEncoder.encode(scope, StandardCharsets.UTF_8)
                + "&code_challenge="
                + codeChallenge()
                + "&code_challenge_method=S256",
            null);
    assertThat(authorize.statusCode()).as("body was: %s", authorize.body()).isEqualTo(302);

    String session = location(authorize).replaceAll(".*session=", "");

    Browser browser = new Browser(authorize);
    browser.get("/login?session=" + session);
    HttpResponse<String> loggedIn =
        browser.post(
            "/login", "session=" + session + "&username=" + username + "&password=" + password);
    assertThat(loggedIn.statusCode()).as("login body: %s", loggedIn.body()).isEqualTo(302);

    session = location(loggedIn).replaceAll(".*session=", "");
    HttpResponse<String> consentPage = browser.get("/consent?session=" + session);

    HttpResponse<String> approved =
        consentPage.statusCode() == 302
            ? consentPage
            : browser.post("/consent", "session=" + session + "&approved=true");
    assertThat(approved.statusCode()).isEqualTo(302);

    Matcher code = CODE_PARAM.matcher(location(approved));
    assertThat(code.find()).as("no code in %s", location(approved)).isTrue();
    return code.group(1);
  }

  private String exchangeCode(String code) throws Exception {
    HttpResponse<String> token =
        send(
            request("/token")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(
                    HttpRequest.BodyPublishers.ofString(
                        "grant_type=authorization_code&client_id="
                            + CONSOLE_CLIENT
                            + "&code="
                            + code
                            + "&redirect_uri="
                            + URLEncoder.encode(CONSOLE_REDIRECT_URI, StandardCharsets.UTF_8)
                            + "&code_verifier="
                            + CODE_VERIFIER))
                .build());
    assertThat(token.statusCode()).as("token body: %s", token.body()).isEqualTo(200);
    return token.body();
  }

  private final class Browser {
    private String csrfToken;
    private final java.util.Map<String, String> cookies = new java.util.LinkedHashMap<>();

    private Browser(HttpResponse<String> response) {
      update(response);
    }

    private void update(HttpResponse<String> response) {
      Matcher matcher = CSRF_FIELD.matcher(response.body());
      if (matcher.find()) csrfToken = matcher.group(1);
      for (String header : response.headers().allValues("set-cookie")) {
        String[] pair = header.split(";", 2)[0].split("=", 2);
        if (header.toLowerCase().contains("max-age=0")) cookies.remove(pair[0]);
        else cookies.put(pair[0], pair.length > 1 ? pair[1] : "");
      }
    }

    private String cookieHeader() {
      return cookies.entrySet().stream()
          .map(entry -> entry.getKey() + "=" + entry.getValue())
          .collect(java.util.stream.Collectors.joining("; "));
    }

    private HttpResponse<String> get(String path) throws Exception {
      HttpResponse<String> response =
          send(request(path).header("Cookie", cookieHeader()).GET().build());
      update(response);
      return response;
    }

    private HttpResponse<String> post(String path, String body) throws Exception {
      HttpResponse<String> response =
          send(
              request(path)
                  .header("Content-Type", "application/x-www-form-urlencoded")
                  .header("Cookie", cookieHeader())
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          body + "&_csrf=" + URLEncoder.encode(csrfToken, StandardCharsets.UTF_8)))
                  .build());
      update(response);
      return response;
    }
  }

  private static String codeChallenge() throws Exception {
    byte[] digest =
        MessageDigest.getInstance("SHA-256")
            .digest(CODE_VERIFIER.getBytes(StandardCharsets.US_ASCII));
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
  }

  private static String location(HttpResponse<String> response) {
    return response.headers().firstValue("Location").orElseThrow();
  }

  private static String jsonField(String json, String field) {
    String marker = "\"" + field + "\":\"";
    int start = json.indexOf(marker);
    assertThat(start).as("field %s present in %s", field, json).isNotNegative();
    start += marker.length();
    return json.substring(start, json.indexOf('"', start));
  }

  private HttpResponse<String> get(String path, String bearerToken) throws Exception {
    HttpRequest.Builder builder = request(path).GET();
    if (bearerToken != null) {
      builder.header("Authorization", "Bearer " + bearerToken);
    }
    return send(builder.build());
  }

  private HttpRequest.Builder request(String path) {
    return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .timeout(Duration.ofSeconds(10));
  }

  private HttpResponse<String> send(HttpRequest request) throws Exception {
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }
}
