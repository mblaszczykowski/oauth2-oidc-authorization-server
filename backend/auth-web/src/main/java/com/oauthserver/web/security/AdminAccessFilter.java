package com.oauthserver.web.security;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Role;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.web.http.RequestPaths;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Set;
import java.util.UUID;

/**
 * Authenticates {@code /admin/**} with an access token issued by this very server.
 * <p>
 * It used to be a single shared API key. That key was one secret held by everyone who could
 * reach the console, it appeared in the frontend bundle, and — the part that mattered most — it
 * carried no identity, so every administrative action landed in the audit trail attributed to
 * "whoever had the key". Rotating it meant redeploying every console.
 * <p>
 * Two independent conditions now have to hold, and they are not redundant:
 * <ul>
 *   <li>the token carries the {@code admin} scope — the USER agreed that THIS client may act
 *       administratively on their behalf;</li>
 *   <li>the token's subject holds {@link Role#ADMIN} — that user is actually an administrator.</li>
 * </ul>
 * Checking only the scope would let any user log into an admin-scoped client and be treated as
 * an admin. Checking only the role would let any client an administrator ever signed into wield
 * their full authority. Delegation and authority are different questions.
 * <p>
 * Roles are read from the database on each request rather than trusted from a claim in the
 * token, so revoking someone's admin rights takes effect immediately instead of when their
 * last-issued token happens to expire.
 */
@Component
public class AdminAccessFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(AdminAccessFilter.class);

    private static final String ADMIN_PREFIX = "/admin";
    private static final String EVENTS_PATH = "/admin/events";
    private static final String ADMIN_SCOPE = "admin";

    /** Request attribute carrying the authenticated administrator to the controllers. */
    public static final String ADMIN_USER_ATTRIBUTE = "com.oauthserver.adminUser";

    private final AccessTokenAuthenticator accessTokenAuthenticator;
    private final UserRepository userRepository;

    public AdminAccessFilter(AccessTokenAuthenticator accessTokenAuthenticator, UserRepository userRepository) {
        this.accessTokenAuthenticator = accessTokenAuthenticator;
        this.userRepository = userRepository;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // The path comes from RequestPaths, never getRequestURI(): the raw URI is undecoded while
        // Spring MVC routes on the decoded one, and matching the wrong string here once made the
        // entire admin API reachable at /%61dmin/... with no check at all.
        //
        // A preflight carries none of our headers and must reach CORS handling.
        return !RequestPaths.isUnder(request, ADMIN_PREFIX)
                || HttpMethod.OPTIONS.matches(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = RequestPaths.of(request);
        try {
            JWTClaimsSet claims = accessTokenAuthenticator.authenticate(
                    request, authorizationHeader(request, path), request.getHeader("DPoP"), path);

            requireAdminScope(claims);
            User admin = requireAdminUser(claims);

            // Downstream controllers write audit entries; this is what lets those entries name a
            // person instead of "the holder of the key".
            request.setAttribute(ADMIN_USER_ATTRIBUTE, admin);
        } catch (OAuthException e) {
            unauthorized(response, e.getMessage());
            return;
        }
        chain.doFilter(request, response);
    }

    /**
     * {@code EventSource} cannot set request headers, so the SSE stream also accepts the token as
     * a query parameter. Scoped to exactly {@code /admin/events} so access tokens do not end up
     * in the access log for ordinary admin calls — the same trade-off, and the same containment,
     * the shared key had before it.
     */
    private static String authorizationHeader(HttpServletRequest request, String path) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null && EVENTS_PATH.equals(path)) {
            String queryToken = request.getParameter("access_token");
            if (queryToken != null) {
                return "Bearer " + queryToken;
            }
        }
        return header;
    }

    private static void requireAdminScope(JWTClaimsSet claims) {
        Set<String> scope;
        try {
            scope = Scopes.parse(claims.getStringClaim("scope"));
        } catch (ParseException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token scope is unreadable");
        }
        if (!scope.contains(ADMIN_SCOPE)) {
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token is missing the admin scope");
        }
    }

    private User requireAdminUser(JWTClaimsSet claims) {
        UUID userId;
        try {
            userId = UUID.fromString(claims.getSubject());
        } catch (IllegalArgumentException | NullPointerException e) {
            // A client_credentials token has a client_id as its subject and no end user behind
            // it. An administrator is a person, so such a token can never satisfy this filter.
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "Token does not represent a user");
        }
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User does not exist"));
        if (!user.hasRole(Role.ADMIN)) {
            log.warn("Rejected an admin request for user={} — token had the admin scope but the "
                    + "user does not hold the ADMIN role", user.username());
            throw new OAuthException(OAuthErrorCode.INVALID_TOKEN, "User is not an administrator");
        }
        return user;
    }

    private static void unauthorized(HttpServletResponse response, String description) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE,
                "Bearer realm=\"admin\", error=\"invalid_token\", error_description=\""
                        + description.replace("\\", " ").replace("\"", " ") + "\"");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"invalid_token\",\"error_description\":\""
                + description.replace("\\", " ").replace("\"", " ") + "\"}");
    }
}
