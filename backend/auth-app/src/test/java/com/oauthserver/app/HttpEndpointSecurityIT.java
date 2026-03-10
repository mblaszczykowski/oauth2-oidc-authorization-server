package com.oauthserver.app;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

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
        properties = {
                "oauth.admin-api-key=" + HttpEndpointSecurityIT.ADMIN_KEY,
                // The PAR tests exercise the real /authorize validation chain, so they need a
                // registered client; the demo seed provides one (public + PKCE).
                "oauth.demo-data-enabled=true",
                // DPoP proofs are checked against the CONFIGURED issuer, not the request's Host
                // header, so the tests below build htu from this value rather than the random port.
                "oauth.issuer=" + HttpEndpointSecurityIT.ISSUER
        })
class HttpEndpointSecurityIT {

    static final String ADMIN_KEY = "test-admin-key";
    static final String ISSUER = "http://localhost:8080";

    private static final String DEMO_REDIRECT_URI = "http://localhost:5174/callback";
    /** S256 challenge for an arbitrary fixed verifier — the value itself is irrelevant here,
     *  only that /authorize's PKCE handler accepts a well-formed one. */
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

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

    // ---------------------------------------------------------------- RFC 9126 (PAR)

    /**
     * The full PAR round trip: push the request over the authenticated back channel, then hand
     * only the opaque request_uri to the browser.
     */
    @Test
    void aPushedAuthorizationRequestCanBeRedeemedAtTheAuthorizationEndpoint() throws Exception {
        String requestUri = pushAuthorizationRequest();
        assertThat(requestUri).startsWith("urn:ietf:params:oauth:request_uri:");

        HttpResponse<String> authorize = get(
                "/authorize?client_id=demo-client&request_uri=" + URLEncoder.encode(requestUri, StandardCharsets.UTF_8));

        assertThat(authorize.statusCode()).as("a valid pushed request continues into the login step").isEqualTo(302);
        assertThat(authorize.headers().firstValue("Location").orElseThrow()).startsWith("/login?session=");
    }

    /** RFC 9126 §4 — a request_uri is single-use. */
    @Test
    void aPushedAuthorizationRequestCannotBeRedeemedTwice() throws Exception {
        String requestUri = pushAuthorizationRequest();
        String path = "/authorize?client_id=demo-client&request_uri="
                + URLEncoder.encode(requestUri, StandardCharsets.UTF_8);

        assertThat(get(path).statusCode()).isEqualTo(302);
        assertThat(get(path).statusCode())
                .as("the second redemption must be rejected, not silently replayed")
                .isEqualTo(400);
    }

    /** RFC 9126 §2.2 — the client_id at /authorize must match the one that pushed the request. */
    @Test
    void anotherClientCannotRedeemAPushedRequestUri() throws Exception {
        String requestUri = pushAuthorizationRequest();

        HttpResponse<String> response = get("/authorize?client_id=service-client&request_uri="
                + URLEncoder.encode(requestUri, StandardCharsets.UTF_8));

        assertThat(response.statusCode()).isEqualTo(400);
    }

    /** RFC 9126 §2.1 — a pushed request may not itself reference another pushed request. */
    @Test
    void aPushedRequestMayNotContainARequestUri() throws Exception {
        HttpResponse<String> response = postForm("/par",
                "client_id=demo-client&response_type=code&scope=openid"
                        + "&redirect_uri=" + URLEncoder.encode(DEMO_REDIRECT_URI, StandardCharsets.UTF_8)
                        + "&code_challenge=" + CODE_CHALLENGE + "&code_challenge_method=S256"
                        + "&request_uri=urn:ietf:params:oauth:request_uri:smuggled");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("invalid_request");
    }

    /** PAR runs the same validation chain as /authorize, so a bad request fails fast as JSON. */
    @Test
    void anInvalidPushedRequestIsRejectedAsJsonRatherThanStored() throws Exception {
        HttpResponse<String> response = postForm("/par",
                "client_id=demo-client&response_type=code&scope=openid"
                        + "&redirect_uri=" + URLEncoder.encode("https://evil.example/cb", StandardCharsets.UTF_8)
                        + "&code_challenge=" + CODE_CHALLENGE + "&code_challenge_method=S256");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("error");
    }

    private String pushAuthorizationRequest() throws Exception {
        HttpResponse<String> response = postForm("/par",
                "client_id=demo-client&response_type=code&scope=openid"
                        + "&redirect_uri=" + URLEncoder.encode(DEMO_REDIRECT_URI, StandardCharsets.UTF_8)
                        + "&code_challenge=" + CODE_CHALLENGE + "&code_challenge_method=S256");

        assertThat(response.statusCode()).as("PAR returns 201 Created, body was: %s", response.body()).isEqualTo(201);
        return response.body().replaceAll(".*\"request_uri\"\\s*:\\s*\"([^\"]+)\".*", "$1");
    }

    // ---------------------------------------------------------------- RFC 9449 (DPoP)

    /**
     * With a proof, the token comes back sender-constrained: token_type flips to DPoP and the
     * access token carries cnf.jkt. Without one, the same client still gets a plain bearer token
     * — DPoP is additive, so existing clients keep working.
     */
    @Test
    void presentingADpopProofYieldsASenderConstrainedAccessToken() throws Exception {
        ECKey clientKey = new ECKeyGenerator(Curve.P_256).generate();

        HttpResponse<String> response = postForm("/token",
                "grant_type=client_credentials&client_id=service-client&client_secret=service-secret",
                dpopProof(clientKey, "POST", ISSUER + "/token", null));

        assertThat(response.statusCode()).as("body was: %s", response.body()).isEqualTo(200);
        assertThat(response.body()).contains("\"token_type\":\"DPoP\"");

        String accessToken = jsonField(response.body(), "access_token");
        String expectedThumbprint = clientKey.toPublicJWK().computeThumbprint().toString();
        assertThat(claimsOf(accessToken)).contains(expectedThumbprint);
    }

    @Test
    void aTokenRequestWithoutAProofStillGetsAPlainBearerToken() throws Exception {
        HttpResponse<String> response = postForm("/token",
                "grant_type=client_credentials&client_id=service-client&client_secret=service-secret");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"token_type\":\"Bearer\"");
        assertThat(claimsOf(jsonField(response.body(), "access_token"))).doesNotContain("cnf");
    }

    /** RFC 9449 §11.1 — a proof is single-use, or a captured request could simply be resent. */
    @Test
    void aDpopProofCannotBeReplayed() throws Exception {
        ECKey clientKey = new ECKeyGenerator(Curve.P_256).generate();
        String proof = dpopProof(clientKey, "POST", ISSUER + "/token", null);
        String form = "grant_type=client_credentials&client_id=service-client&client_secret=service-secret";

        assertThat(postForm("/token", form, proof).statusCode()).isEqualTo(200);

        HttpResponse<String> replay = postForm("/token", form, proof);
        assertThat(replay.statusCode()).isEqualTo(400);
        assertThat(replay.body()).contains("invalid_dpop_proof");
    }

    /**
     * The binding is driven by the token, not by how the caller framed the request. Accepting a
     * bound token under the Bearer scheme would make the binding opt-out at the attacker's
     * discretion, which is no binding at all.
     */
    @Test
    void aBoundTokenIsRefusedWhenPresentedAsAPlainBearerToken() throws Exception {
        ECKey clientKey = new ECKeyGenerator(Curve.P_256).generate();
        HttpResponse<String> issued = postForm("/token",
                "grant_type=client_credentials&client_id=service-client&client_secret=service-secret",
                dpopProof(clientKey, "POST", ISSUER + "/token", null));
        String boundToken = jsonField(issued.body(), "access_token");

        HttpResponse<String> asBearer = send(request("/userinfo")
                .header("Authorization", "Bearer " + boundToken).GET().build());

        assertThat(asBearer.statusCode()).isEqualTo(401);
        assertThat(asBearer.body()).contains("DPoP-bound");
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

    private HttpResponse<String> postForm(String path, String body) throws IOException, InterruptedException {
        return send(request(path)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build());
    }

    private HttpResponse<String> postForm(String path, String body, String dpopProof)
            throws IOException, InterruptedException {
        return send(request(path)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("DPoP", dpopProof)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build());
    }

    private static String dpopProof(ECKey key, String htm, String htu, String ath) throws Exception {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date())
                .claim("htm", htm)
                .claim("htu", htu);
        if (ath != null) {
            claims.claim("ath", ath);
        }
        SignedJWT proof = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("dpop+jwt"))
                        .jwk(key.toPublicJWK())
                        .build(),
                claims.build());
        proof.sign(new ECDSASigner(key));
        return proof.serialize();
    }

    /** The decoded payload of a JWT, as text — enough to assert a claim is present or absent. */
    private static String claimsOf(String jwt) {
        return new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
    }

    /** Enough JSON for a test: pulls one string field out of a flat response body. */
    private static String jsonField(String json, String field) {
        String marker = '"' + field + "\":\"";
        int start = json.indexOf(marker);
        assertThat(start).as("field %s present in %s", field, json).isNotNegative();
        start += marker.length();
        return json.substring(start, json.indexOf('"', start));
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
