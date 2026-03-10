package com.oauthserver.app;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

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

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin API used to be gated by one shared API key. This drives what replaced it, end to end
 * and over real HTTP: the console is now an OAuth client of the server it administers, so getting
 * in means completing the same {@code /authorize -> /login -> /consent -> /token} flow as any
 * other client and presenting the resulting access token.
 * <p>
 * The two negative cases are the point of the design, and neither is redundant:
 * <ul>
 *   <li>an admin-scoped token for a user WITHOUT the role is refused — otherwise any user could
 *       consent to an admin-scoped client and become an administrator;</li>
 *   <li>a token for the admin user WITHOUT the admin scope is refused — otherwise any client
 *       that administrator ever signed into could act with their full authority.</li>
 * </ul>
 */
@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "oauth.demo-data-enabled=true")
class AdminAccessIT {

    private static final String CONSOLE_CLIENT = "console-client";
    private static final String CONSOLE_REDIRECT_URI = "http://localhost:5173/callback";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    private static final Pattern CSRF_FIELD = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");
    private static final Pattern CODE_PARAM = Pattern.compile("[?&]code=([^&]+)");

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17-alpine");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> valkey = new GenericContainer<>("valkey/valkey:8-alpine").withExposedPorts(6379);

    @LocalServerPort
    private int port;

    private final HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    void theAdminApiRejectsARequestWithNoToken() throws Exception {
        HttpResponse<String> response = get("/admin/clients", null);

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().firstValue("WWW-Authenticate")).isPresent();
    }

    /** The percent-encoding bypass, re-pinned against the replacement filter. */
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
        // The demo user can sign into console-client and consent to `admin` like anyone else.
        // Scope alone must not be enough — this is what makes the role a real check.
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
        // Same issuer, same audience, same signing key — only the RFC 9068 `typ` separates them.
        String idToken = signInAndGetIdToken("admin", "admin1234", "openid admin");

        assertThat(get("/admin/clients", idToken).statusCode()).isEqualTo(401);
    }

    // ---------------------------------------------------------------- the flow, as a browser does it

    private String signInAndGetToken(String username, String password, String scope) throws Exception {
        return jsonField(exchangeCode(authorizationCodeFor(username, password, scope)), "access_token");
    }

    private String signInAndGetIdToken(String username, String password, String scope) throws Exception {
        return jsonField(exchangeCode(authorizationCodeFor(username, password, scope)), "id_token");
    }

    /** {@code /authorize -> /login -> /consent}, carrying the CSRF cookie a browser would. */
    private String authorizationCodeFor(String username, String password, String scope) throws Exception {
        HttpResponse<String> authorize = get("/authorize"
                + "?client_id=" + CONSOLE_CLIENT
                + "&redirect_uri=" + URLEncoder.encode(CONSOLE_REDIRECT_URI, StandardCharsets.UTF_8)
                + "&response_type=code&state=xyz"
                + "&scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8)
                + "&code_challenge=" + codeChallenge()
                + "&code_challenge_method=S256", null);
        assertThat(authorize.statusCode()).as("body was: %s", authorize.body()).isEqualTo(302);

        String session = location(authorize).replaceAll(".*session=", "");

        HttpResponse<String> loginPage = get("/login?session=" + session, null);
        Browser browser = new Browser(loginPage);
        HttpResponse<String> loggedIn = browser.post("/login",
                "session=" + session + "&username=" + username + "&password=" + password);
        assertThat(loggedIn.statusCode()).as("login body: %s", loggedIn.body()).isEqualTo(302);

        HttpResponse<String> consentPage = get("/consent?session=" + session, null);
        // A remembered consent skips the form and redirects straight back to the client.
        HttpResponse<String> approved = consentPage.statusCode() == 302
                ? consentPage
                : new Browser(consentPage).post("/consent", "session=" + session + "&approved=true");
        assertThat(approved.statusCode()).isEqualTo(302);

        Matcher code = CODE_PARAM.matcher(location(approved));
        assertThat(code.find()).as("no code in %s", location(approved)).isTrue();
        return code.group(1);
    }

    private String exchangeCode(String code) throws Exception {
        HttpResponse<String> token = send(request("/token")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=authorization_code&client_id=" + CONSOLE_CLIENT
                                + "&code=" + code
                                + "&redirect_uri=" + URLEncoder.encode(CONSOLE_REDIRECT_URI, StandardCharsets.UTF_8)
                                + "&code_verifier=" + CODE_VERIFIER))
                .build());
        assertThat(token.statusCode()).as("token body: %s", token.body()).isEqualTo(200);
        return token.body();
    }

    /**
     * A browser's worth of state: the CSRF cookie the server set, and the masked token it
     * rendered into the form. Both are required — CookieCsrfTokenRepository validates the pair,
     * so replaying either one alone is rejected exactly as a cross-site post would be.
     */
    private final class Browser {

        private final String csrfToken;
        private final String cookies;

        private Browser(HttpResponse<String> page) {
            Matcher matcher = CSRF_FIELD.matcher(page.body());
            assertThat(matcher.find()).as("no CSRF field in the rendered form").isTrue();
            this.csrfToken = matcher.group(1);
            this.cookies = page.headers().allValues("set-cookie").stream()
                    .map(header -> header.split(";", 2)[0])
                    .reduce((a, b) -> a + "; " + b)
                    .orElse("");
        }

        private HttpResponse<String> post(String path, String body) throws Exception {
            return send(request(path)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Cookie", cookies)
                    .POST(HttpRequest.BodyPublishers.ofString(
                            body + "&_csrf=" + URLEncoder.encode(csrfToken, StandardCharsets.UTF_8)))
                    .build());
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String codeChallenge() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(CODE_VERIFIER.getBytes(StandardCharsets.US_ASCII));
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
