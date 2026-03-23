package com.oauthserver.app;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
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
    properties = {"oauth.demo-data-enabled=true"})
class DeviceGrantIT {

  private static final String CLIENT_ID = "tv-client";
  private static final String CLIENT_SECRET = "tv-secret";
  private static final Pattern CSRF_FIELD = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");

  @Container @ServiceConnection
  static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

  @Container
  @ServiceConnection(name = "redis")
  static GenericContainer<?> valkey =
      new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

  @LocalServerPort private int port;

  @Autowired private ClientRepository clientRepository;
  @Autowired private SecretVerifier secretVerifier;

  private final HttpClient http =
      HttpClient.newBuilder()
          .followRedirects(HttpClient.Redirect.NEVER)
          .connectTimeout(Duration.ofSeconds(5))
          .build();

  @BeforeEach
  void registerDeviceClient() {
    if (clientRepository.findByClientId(CLIENT_ID).isPresent()) {
      return;
    }
    Instant now = Instant.now();

    clientRepository.save(
        new Client(
            CLIENT_ID,
            secretVerifier.encode(CLIENT_SECRET),
            "Living room TV",
            true,
            Set.of(),
            Set.of(GrantType.DEVICE_CODE, GrantType.REFRESH_TOKEN),
            Set.of("openid", "profile", "email"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            now,
            now));
  }

  @Test
  void aDeviceIsAuthorizedOnASecondScreenAndItsNextPollReturnsTokens() throws Exception {
    HttpResponse<String> authorization = requestDeviceAuthorization("openid profile");
    assertThat(authorization.statusCode())
        .as("POST /device_authorization, body was: %s", authorization.body())
        .isEqualTo(200);

    String deviceCode = json(authorization.body(), "device_code");
    String userCode = json(authorization.body(), "user_code");
    assertThat(userCode).matches("[A-Z]{4}-[A-Z]{4}");
    assertThat(json(authorization.body(), "verification_uri")).endsWith("/device");
    assertThat(json(authorization.body(), "verification_uri_complete"))
        .endsWith("/device?user_code=" + userCode);
    assertThat(json(authorization.body(), "expires_in")).isEqualTo("600");
    assertThat(json(authorization.body(), "interval")).isEqualTo("5");

    HttpResponse<String> pending = poll(deviceCode);
    assertThat(pending.statusCode()).isEqualTo(400);
    assertThat(json(pending.body(), "error")).isEqualTo("authorization_pending");

    approveOnTheVerificationPage(userCode);

    HttpResponse<String> issued = poll(deviceCode);
    assertThat(issued.statusCode()).as("body was: %s", issued.body()).isEqualTo(200);
    assertThat(json(issued.body(), "token_type")).isEqualTo("Bearer");
    assertThat(json(issued.body(), "access_token")).isNotBlank();
    assertThat(json(issued.body(), "refresh_token")).isNotBlank();
    assertThat(json(issued.body(), "scope")).contains("openid");
    assertThat(json(issued.body(), "id_token"))
        .as("scope contained openid and there is a real end user behind this grant")
        .isNotBlank();

    HttpResponse<String> replayed = poll(deviceCode);
    assertThat(replayed.statusCode()).isEqualTo(400);
    assertThat(json(replayed.body(), "error")).isEqualTo("invalid_grant");
  }

  @Test
  void pollingFasterThanTheIntervalIsAnsweredSlowDown() throws Exception {
    String deviceCode = json(requestDeviceAuthorization("openid").body(), "device_code");

    assertThat(json(poll(deviceCode).body(), "error")).isEqualTo("authorization_pending");

    HttpResponse<String> tooFast = poll(deviceCode);
    assertThat(tooFast.statusCode()).isEqualTo(400);
    assertThat(json(tooFast.body(), "error")).isEqualTo("slow_down");
    assertThat(json(tooFast.body(), "error_description"))
        .as("the raised interval is 5 seconds larger, and permanently so")
        .contains("10 seconds");
  }

  @Test
  void denyingOnTheVerificationPageStopsTheDeviceWithAccessDenied() throws Exception {
    HttpResponse<String> authorization = requestDeviceAuthorization("openid");
    String deviceCode = json(authorization.body(), "device_code");
    String userCode = json(authorization.body(), "user_code");

    decideOnTheVerificationPage(userCode, false);

    HttpResponse<String> denied = poll(deviceCode);
    assertThat(denied.statusCode()).isEqualTo(400);
    assertThat(json(denied.body(), "error"))
        .as("a deleted record would read as invalid_grant and the device would keep polling")
        .isEqualTo("access_denied");
  }

  @Test
  void theVerificationPagePrefillsTheCodeFromVerificationUriComplete() throws Exception {
    String userCode = json(requestDeviceAuthorization("openid").body(), "user_code");

    HttpResponse<String> page =
        get("/device?user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8));

    assertThat(page.statusCode()).isEqualTo(200);
    assertThat(page.body()).contains("value=\"" + userCode + "\"");
    assertThat(page.body()).containsPattern(CSRF_FIELD);
  }

  @Test
  void anApprovalCannotBeSubmittedWithoutSigningIn() throws Exception {
    HttpResponse<String> authorization = requestDeviceAuthorization("openid");
    String deviceCode = json(authorization.body(), "device_code");
    String userCode = json(authorization.body(), "user_code");
    Browser browser = openVerificationPage(userCode);

    HttpResponse<String> forged =
        browser.post(
            "/device",
            "user_code="
                + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                + "&step=decision&approved=true&handle=guessed");

    assertThat(forged.statusCode()).isEqualTo(400);
    assertThat(json(poll(deviceCode).body(), "error"))
        .as("nothing may have been approved")
        .isEqualTo("authorization_pending");
  }

  @Test
  void anUnknownUserCodeIsRefusedWithoutSayingWhy() throws Exception {
    Browser browser = openVerificationPage(null);

    HttpResponse<String> response =
        browser.post("/device", "user_code=ABCD-EFGH&username=demo&password=demo1234");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).contains("not valid any more");
  }

  @Test
  void anUnknownDeviceCodeIsRejectedAsAnInvalidGrant() throws Exception {
    HttpResponse<String> response = poll("not-a-real-device-code");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body(), "error")).isEqualTo("invalid_grant");
  }

  @Test
  void aClientWithoutTheDeviceGrantCannotStartADeviceAuthorization() throws Exception {

    HttpResponse<String> response =
        postForm(
            "/device_authorization",
            "scope=reports:read",
            null,
            basic("service-client", "service-secret"));

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body(), "error")).isEqualTo("unauthorized_client");
  }

  @Test
  void aWrongClientSecretIsRejectedAtTheDeviceAuthorizationEndpoint() throws Exception {
    HttpResponse<String> response =
        postForm("/device_authorization", "scope=openid", null, basic(CLIENT_ID, "not-the-secret"));

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(json(response.body(), "error")).isEqualTo("invalid_client");
  }

  private HttpResponse<String> requestDeviceAuthorization(String scope) throws Exception {
    return postForm(
        "/device_authorization",
        "scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8),
        null,
        basic(CLIENT_ID, CLIENT_SECRET));
  }

  private HttpResponse<String> poll(String deviceCode) throws Exception {
    String encoded = URLEncoder.encode(deviceCode, StandardCharsets.UTF_8);
    return postForm(
        "/token",
        "grant_type="
            + URLEncoder.encode(GrantType.DEVICE_CODE.wireValue(), StandardCharsets.UTF_8)
            + "&device_code="
            + encoded
            + "&code="
            + encoded,
        null,
        basic(CLIENT_ID, CLIENT_SECRET));
  }

  private void approveOnTheVerificationPage(String userCode) throws Exception {
    decideOnTheVerificationPage(userCode, true);
  }

  private void decideOnTheVerificationPage(String userCode, boolean approved) throws Exception {
    Browser browser = openVerificationPage(userCode);

    HttpResponse<String> consent =
        browser.post(
            "/device",
            "user_code="
                + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                + "&step=sign-in&username=demo&password=demo1234");
    assertThat(consent.statusCode()).as("sign-in, body was: %s", consent.body()).isEqualTo(200);
    assertThat(consent.body()).contains("is requesting access");

    String handle = extract(consent.body(), Pattern.compile("name=\"handle\" value=\"([^\"]+)\""));
    HttpResponse<String> decision =
        browser.post(
            "/device",
            "user_code="
                + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                + "&step=decision&approved="
                + approved
                + "&handle="
                + URLEncoder.encode(handle, StandardCharsets.UTF_8));
    assertThat(decision.statusCode()).as("decision, body was: %s", decision.body()).isEqualTo(200);
  }

  private final class Browser {
    private final String csrfToken;
    private final String cookies;

    private Browser(String csrfToken, String cookies) {
      this.csrfToken = csrfToken;
      this.cookies = cookies;
    }

    private HttpResponse<String> post(String path, String body) throws Exception {
      return postForm(path, body, this, null);
    }
  }

  private Browser openVerificationPage(String userCode) throws Exception {
    String path =
        userCode == null
            ? "/device"
            : "/device?user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8);
    HttpResponse<String> page = get(path);
    assertThat(page.statusCode()).isEqualTo(200);

    String cookies =
        page.headers().allValues("set-cookie").stream()
            .map(header -> header.split(";", 2)[0])
            .collect(Collectors.joining("; "));
    return new Browser(extract(page.body(), CSRF_FIELD), cookies);
  }

  private static String basic(String clientId, String clientSecret) {
    return "Basic "
        + Base64.getEncoder()
            .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
  }

  private HttpResponse<String> get(String path) throws IOException, InterruptedException {
    return send(request(path).GET().build());
  }

  private HttpResponse<String> postForm(
      String path, String body, Browser browser, String authorizationHeader)
      throws IOException, InterruptedException {
    String form = body;
    HttpRequest.Builder builder =
        request(path).header("Content-Type", "application/x-www-form-urlencoded");
    if (browser != null) {
      form = form + "&_csrf=" + URLEncoder.encode(browser.csrfToken, StandardCharsets.UTF_8);
      builder.header("Cookie", browser.cookies);
    }
    if (authorizationHeader != null) {
      builder.header("Authorization", authorizationHeader);
    }
    return send(builder.POST(HttpRequest.BodyPublishers.ofString(form)).build());
  }

  private HttpRequest.Builder request(String path) {
    return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .timeout(Duration.ofSeconds(10));
  }

  private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private static String json(String body, String field) {
    Matcher matcher =
        Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(?:\"([^\"]*)\"|([^,}\\s]+))")
            .matcher(body);
    assertThat(matcher.find()).as("field %s in: %s", field, body).isTrue();
    return matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
  }

  private static String extract(String html, Pattern pattern) {
    Matcher matcher = pattern.matcher(html);
    assertThat(matcher.find()).as("pattern %s in: %s", pattern, html).isTrue();
    return matcher.group(1);
  }
}
