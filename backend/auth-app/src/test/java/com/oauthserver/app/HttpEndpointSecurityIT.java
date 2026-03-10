package com.oauthserver.app;

import com.oauthserver.web.security.AdminApiKeyFilter;
import org.junit.jupiter.api.Test;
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
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The only test that drives the application over REAL HTTP, through the REAL filter chain.
 * <p>
 * Every other web test in this repo calls a controller method directly with hand-built
 * arguments, which means the filters, the Spring Security chain and the exception advice were
 * never exercised together. Three separate security bugs lived in exactly that blind spot:
 * <ol>
 *   <li>{@code AdminApiKeyFilter} matched on the RAW request URI while Spring MVC routes on the
 *       DECODED one, so {@code GET /%61dmin/clients} reached the admin controller with no API
 *       key checked at all;</li>
 *   <li>the same mismatch let {@code /%6Cogin} skip rate limiting entirely;</li>
 *   <li>{@code POST /userinfo} — which OIDC Core §5.3.1 REQUIRES — was rejected by CSRF before
 *       the controller ran, because the exemption list only covered {@code /token*}.</li>
 * </ol>
 * None of the three were visible to a single existing test. They are all pinned below.
 */
@Testcontainers
@ActiveProfiles("demo")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "oauth.admin-api-key=" + HttpEndpointSecurityIT.ADMIN_KEY)
class HttpEndpointSecurityIT {

    static final String ADMIN_KEY = "test-admin-key";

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

    // ---------------------------------------------------------------- admin API key

    @Test
    void adminApiRejectsARequestWithNoApiKey() throws Exception {
        assertThat(get("/admin/clients").statusCode()).isEqualTo(401);
    }

    @Test
    void adminApiAcceptsARequestWithTheCorrectApiKey() throws Exception {
        HttpResponse<String> response = send(request("/admin/clients")
                .header(AdminApiKeyFilter.HEADER, ADMIN_KEY).GET().build());
        assertThat(response.statusCode()).isEqualTo(200);
    }

    @Test
    void adminApiRejectsAWrongApiKey() throws Exception {
        HttpResponse<String> response = send(request("/admin/clients")
                .header(AdminApiKeyFilter.HEADER, "not-the-key").GET().build());
        assertThat(response.statusCode()).isEqualTo(401);
    }

    /**
     * The regression that matters most: {@code %61} decodes to {@code a}, so Spring MVC routes
     * this to {@code AdminClientsController} — the filter MUST see the same path the router does.
     */
    @Test
    void adminApiCannotBeReachedByPercentEncodingThePath() throws Exception {
        assertThat(get("/%61dmin/clients").statusCode())
                .as("percent-encoded /admin must still hit the API-key filter")
                .isEqualTo(401);
        assertThat(get("/%61%64%6D%69%6E/clients").statusCode())
                .as("fully percent-encoded /admin must still hit the API-key filter")
                .isEqualTo(401);
        assertThat(get("/admin/%63lients").statusCode())
                .as("percent-encoding in a later segment must not matter either")
                .isEqualTo(401);
    }

    // ---------------------------------------------------------------- rate limiting

    /**
     * /login allows 20 requests per minute per IP. Before the path fix, an encoded path skipped
     * the rule lookup entirely and could be hammered without limit.
     */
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

    // ---------------------------------------------------------------- OIDC / RFC conformance

    /**
     * OIDC Core §5.3.1 requires POST support at /userinfo. The request carries a Bearer token,
     * not a session cookie, so CSRF must not apply: a missing/!invalid token has to come back as
     * 401 from the controller, never 403 from CsrfFilter.
     */
    @Test
    void postToUserinfoIsNotBlockedByCsrf() throws Exception {
        HttpResponse<String> response = send(request("/userinfo")
                .header("Authorization", "Bearer not-a-real-token")
                .POST(HttpRequest.BodyPublishers.noBody()).build());

        assertThat(response.statusCode())
                .as("POST /userinfo must reach the controller, not be rejected by CSRF")
                .isEqualTo(401);
        assertThat(response.headers().firstValue("WWW-Authenticate")).isPresent();
    }

    /** RFC 9110 §15.5.6 — a known path with an unsupported method is 405 + Allow, not 500. */
    @Test
    void wrongMethodOnTheTokenEndpointIsMethodNotAllowed() throws Exception {
        HttpResponse<String> response = get("/token");

        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(response.headers().firstValue("Allow")).isPresent();
        assertThat(response.body()).contains("invalid_request");
    }

    /** RFC 8414 — discovery must be reachable at both well-known locations. */
    @Test
    void discoveryIsServedAtBothWellKnownPaths() throws Exception {
        assertThat(get("/.well-known/openid-configuration").statusCode()).isEqualTo(200);
        assertThat(get("/.well-known/oauth-authorization-server").statusCode()).isEqualTo(200);
    }

    // ---------------------------------------------------------------- helpers

    private HttpResponse<String> get(String path) throws IOException, InterruptedException {
        return send(request(path).GET().build());
    }

    /** {@code URI.create} keeps the path exactly as written — percent-escapes are NOT normalized. */
    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .timeout(Duration.ofSeconds(10));
    }

    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }
}
