package com.oauthserver.web.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

/**
 * Spring Security is used here EXCLUSIVELY for CSRF on our own /login and /consent forms —
 * everything else (who may call /token, /authorize, /userinfo...) is controlled by hand inside
 * the controllers based on OAuth logic, not Security annotations (ADR-0001).
 * CookieCsrfTokenRepository instead of the session-based one, so the same mechanism later also
 * works with the React console (reading the XSRF-TOKEN cookie from JS).
 */
@Configuration
public class WebSecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, ClientRedirectUriCorsConfigurationSource corsSource) throws Exception {
        http
                .cors(cors -> cors.configurationSource(corsSource))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(cookieCsrfTokenRepository())
                        // Only endpoints with unsafe methods that are authenticated some other
                        // way than by cookie. /.well-known/** is GET-only, so CsrfFilter never
                        // touches it. /userinfo IS here: OIDC Core 1.0 §5.3.1 requires POST as
                        // well as GET, and that POST carries a Bearer token, not a session
                        // cookie — without the exemption every compliant client's POST /userinfo
                        // was rejected with 403 before the controller ever ran.
                        .ignoringRequestMatchers("/token", "/token/introspect", "/token/revoke",
                                "/par", "/device_authorization", "/userinfo", "/admin/**"))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                // /admin/** is protected by AdminApiKeyFilter, not Spring Security rules — the
                // rest of the API authorizes itself with OAuth logic inside the controllers
                // (ADR-0001).
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .headers(headers -> headers
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        // The /login and /consent screens render data from the client
                        // registration. Escaping is the primary defense (SimplePage.esc), CSP
                        // is the second layer.
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"))
                        // The authorization session id is in the URL, so the Referer must never
                        // leave this origin.
                        .referrerPolicy(referrer -> referrer.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN)));
        return http.build();
    }

    /**
     * {@code withHttpOnlyFalse()} is required here because the /login and /consent forms are
     * server-rendered and the token ends up in a hidden field — but the cookie still needs
     * SameSite and Secure, which {@code CookieCsrfTokenRepository} does NOT set by default.
     * Without {@code secure}, the cookie would travel in plaintext once behind a TLS terminator.
     */
    private CookieCsrfTokenRepository cookieCsrfTokenRepository() {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> cookie.sameSite("Lax").secure(true));
        return repository;
    }
}
