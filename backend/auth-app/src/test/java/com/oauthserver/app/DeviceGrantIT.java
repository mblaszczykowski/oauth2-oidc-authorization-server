package com.oauthserver.app;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;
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

import static org.assertj.core.api.Assertions.assertThat;

/**
 * RFC 8628 end to end over REAL HTTP: a device asks for a code, a human approves it on a second
 * screen, and the device's next poll comes back with tokens.
 * <p>
 * This has to be an HTTP test rather than another unit test, because the parts of RFC 8628 most
 * likely to break are the parts a unit test cannot see: whether {@code /device_authorization}
 * survives the filter chain, whether the verification form's CSRF token round-trips, and above
 * all whether the §3.5 error codes actually reach the wire — {@code authorization_pending},
 * {@code slow_down} and {@code expired_token} have no {@code OAuthErrorCode} constant, so they
 * exist only if {@code DeviceGrantErrorHandler} really does outrank {@code OAuthExceptionHandler}
 * in the advice chain. That ordering is invisible to every other kind of test, and a device
 * client that gets {@code invalid_grant} where it expected {@code authorization_pending} stops
 * polling and never logs in.
 */
@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                // The demo seed provides the `demo`/`demo1234` user this test signs in as; the
                // device-capable client is registered below, because no seeded client has the
                // device_code grant.
                "oauth.demo-data-enabled=true"
        })
class DeviceGrantIT {

    private static final String CLIENT_ID = "tv-client";
    private static final String CLIENT_SECRET = "tv-secret";
    private static final Pattern CSRF_FIELD = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> valkey = new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

    @LocalServerPort
    private int port;

    @Autowired
    private ClientRepository clientRepository;
    @Autowired
    private SecretVerifier secretVerifier;

    private final HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @BeforeEach
    void registerDeviceClient() {
        if (clientRepository.findByClientId(CLIENT_ID).isPresent()) {
            return;
        }
        Instant now = Instant.now();
        // No redirect_uris at all — this grant never redirects anywhere, which is exactly why it
        // adds no open-redirect surface (ADR-0004).
        clientRepository.save(new Client(CLIENT_ID, secretVerifier.encode(CLIENT_SECRET),
                "Living room TV", true, Set.of(),
                Set.of(GrantType.DEVICE_CODE, GrantType.REFRESH_TOKEN),
                Set.of("openid", "profile", "email"), TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, now, now));
    }

    // ---------------------------------------------------------------- the whole flow

    @Test
    void aDeviceIsAuthorizedOnASecondScreenAndItsNextPollReturnsTokens() throws Exception {
        HttpResponse<String> authorization = requestDeviceAuthorization("openid profile");
        assertThat(authorization.statusCode())
                .as("POST /device_authorization, body was: %s", authorization.body()).isEqualTo(200);

        String deviceCode = json(authorization.body(), "device_code");
        String userCode = json(authorization.body(), "user_code");
        assertThat(userCode).matches("[A-Z]{4}-[A-Z]{4}");
        assertThat(json(authorization.body(), "verification_uri")).endsWith("/device");
        assertThat(json(authorization.body(), "verification_uri_complete"))
                .endsWith("/device?user_code=" + userCode);
        assertThat(json(authorization.body(), "expires_in")).isEqualTo("600");
        assertThat(json(authorization.body(), "interval")).isEqualTo("5");

        // The device starts polling before anybody has touched the second screen.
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

        // RFC 8628 §3.5 — a device code is single-use.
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

    // ---------------------------------------------------------------- the verification page

    @Test
    void theVerificationPagePrefillsTheCodeFromVerificationUriComplete() throws Exception {
        String userCode = json(requestDeviceAuthorization("openid").body(), "user_code");

        HttpResponse<String> page = get("/device?user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8));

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

        // Straight to the decision step, with a CSRF token this browser is perfectly entitled to
        // and no sign-in at all — the shape of the bug ADR-0006 records against POST /consent.
        HttpResponse<String> forged = browser.post("/device",
                "user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                        + "&step=decision&approved=true&handle=guessed");

        assertThat(forged.statusCode()).isEqualTo(400);
        assertThat(json(poll(deviceCode).body(), "error"))
                .as("nothing may have been approved")
                .isEqualTo("authorization_pending");
    }

    @Test
    void anUnknownUserCodeIsRefusedWithoutSayingWhy() throws Exception {
        Browser browser = openVerificationPage(null);

        HttpResponse<String> response = browser.post("/device",
                "user_code=ABCD-EFGH&username=demo&password=demo1234");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("not valid any more");
    }

    // ---------------------------------------------------------------- the token endpoint

    @Test
    void anUnknownDeviceCodeIsRejectedAsAnInvalidGrant() throws Exception {
        HttpResponse<String> response = poll("not-a-real-device-code");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(json(response.body(), "error")).isEqualTo("invalid_grant");
    }

    @Test
    void aClientWithoutTheDeviceGrantCannotStartADeviceAuthorization() throws Exception {
        // service-client is seeded with client_credentials only.
        HttpResponse<String> response = postForm("/device_authorization", "scope=reports:read",
                null, basic("service-client", "service-secret"));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(json(response.body(), "error")).isEqualTo("unauthorized_client");
    }

    @Test
    void aWrongClientSecretIsRejectedAtTheDeviceAuthorizationEndpoint() throws Exception {
        HttpResponse<String> response = postForm("/device_authorization", "scope=openid",
                null, basic(CLIENT_ID, "not-the-secret"));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(json(response.body(), "error")).isEqualTo("invalid_client");
    }

    // ---------------------------------------------------------------- flow helpers

    /**
     * Deliberately sent with no CSRF token and no cookie jar, because a television has neither:
     * {@code /device_authorization} is a back-channel call authenticated with a client secret,
     * so it belongs in {@code WebSecurityConfig}'s CSRF exemption list next to {@code /token}
     * and {@code /par}. Every device authorization in this class goes through here, so removing
     * that exemption turns the whole file red with 403s rather than failing silently in
     * production.
     */
    private HttpResponse<String> requestDeviceAuthorization(String scope) throws Exception {
        return postForm("/device_authorization", "scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8),
                null, basic(CLIENT_ID, CLIENT_SECRET));
    }

    /**
     * RFC 8628 §3.4 calls this parameter {@code device_code}. Both spellings are sent because
     * {@code TokenController} currently maps only the {@code code} form field into
     * {@code TokenRequest} — the one-line change that makes {@code device_code} alone work is
     * reported with this feature, and this call keeps passing once it lands.
     */
    private HttpResponse<String> poll(String deviceCode) throws Exception {
        String encoded = URLEncoder.encode(deviceCode, StandardCharsets.UTF_8);
        return postForm("/token",
                "grant_type=" + URLEncoder.encode(GrantType.DEVICE_CODE.wireValue(), StandardCharsets.UTF_8)
                        + "&device_code=" + encoded + "&code=" + encoded,
                null, basic(CLIENT_ID, CLIENT_SECRET));
    }

    private void approveOnTheVerificationPage(String userCode) throws Exception {
        decideOnTheVerificationPage(userCode, true);
    }

    /** Everything the human does: open the page, sign in, then allow or deny. */
    private void decideOnTheVerificationPage(String userCode, boolean approved) throws Exception {
        Browser browser = openVerificationPage(userCode);

        HttpResponse<String> consent = browser.post("/device",
                "user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                        + "&step=sign-in&username=demo&password=demo1234");
        assertThat(consent.statusCode()).as("sign-in, body was: %s", consent.body()).isEqualTo(200);
        assertThat(consent.body()).contains("is requesting access");

        String handle = extract(consent.body(), Pattern.compile("name=\"handle\" value=\"([^\"]+)\""));
        HttpResponse<String> decision = browser.post("/device",
                "user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8)
                        + "&step=decision&approved=" + approved
                        + "&handle=" + URLEncoder.encode(handle, StandardCharsets.UTF_8));
        assertThat(decision.statusCode()).as("decision, body was: %s", decision.body()).isEqualTo(200);
    }

    // ---------------------------------------------------------------- HTTP helpers

    /**
     * A browser's worth of state: the CSRF cookie and the masked token the server rendered into
     * the form. Both are needed on every POST to {@code /device}, because Spring Security
     * compares the two — that page is a real form in a real browser, so unlike the device-facing
     * endpoints it is NOT exempt, and this is what pins that it still works.
     * <p>
     * Each {@code Browser} costs one GET of {@code /device}, and {@code /device} carries the
     * tightest rate limit in the server (20/min per IP, because the user code it accepts is
     * eight guessable characters). The count here is deliberately kept well under that: a test
     * class that trips the rate limiter fails intermittently and teaches everyone to re-run it.
     */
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
        String path = userCode == null
                ? "/device"
                : "/device?user_code=" + URLEncoder.encode(userCode, StandardCharsets.UTF_8);
        HttpResponse<String> page = get(path);
        assertThat(page.statusCode()).isEqualTo(200);

        String cookies = page.headers().allValues("set-cookie").stream()
                .map(header -> header.split(";", 2)[0])
                .collect(Collectors.joining("; "));
        return new Browser(extract(page.body(), CSRF_FIELD), cookies);
    }

    private static String basic(String clientId, String clientSecret) {
        return "Basic " + Base64.getEncoder().encodeToString(
                (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> get(String path) throws IOException, InterruptedException {
        return send(request(path).GET().build());
    }

    private HttpResponse<String> postForm(String path, String body, Browser browser, String authorizationHeader)
            throws IOException, InterruptedException {
        String form = body;
        HttpRequest.Builder builder = request(path).header("Content-Type", "application/x-www-form-urlencoded");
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

    /** Enough JSON for a flat, string-or-number object — the same deliberate shortcut
     *  {@code HttpEndpointSecurityIT} takes rather than pulling a parser into a wire test. */
    private static String json(String body, String field) {
        Matcher matcher = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(?:\"([^\"]*)\"|([^,}\\s]+))")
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
