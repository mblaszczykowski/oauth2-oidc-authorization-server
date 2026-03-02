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
 * Spring Security jest tu WYŁĄCZNIE od CSRF na własnych formularzach /login i /consent —
 * cała reszta (kto może wywołać /token, /authorize, /userinfo...) jest kontrolowana ręcznie
 * wewnątrz kontrolerów na podstawie logiki OAuth, nie adnotacji Security (plan.md §1).
 * CookieCsrfTokenRepository zamiast sesyjnego, żeby ten sam mechanizm działał later również
 * z konsolą React (odczyt ciasteczka XSRF-TOKEN po stronie JS).
 */
@Configuration
public class WebSecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, ClientRedirectUriCorsConfigurationSource corsSource) throws Exception {
        http
                .cors(cors -> cors.configurationSource(corsSource))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(cookieCsrfTokenRepository())
                        // Tylko endpointy z niebezpiecznymi metodami, uwierzytelniane inaczej niż
                        // ciasteczkiem. /userinfo i /.well-known/** były tu zbędne (same GET-y,
                        // a CsrfFilter i tak nie dotyka metod bezpiecznych).
                        .ignoringRequestMatchers("/token", "/token/introspect", "/token/revoke", "/admin/**"))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                // /admin/** chroni AdminApiKeyFilter, nie reguły Spring Security — reszta API
                // autoryzuje się logiką OAuth wewnątrz kontrolerów (plan.md §1).
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .headers(headers -> headers
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        // Ekrany /login i /consent renderują dane z rejestracji klienta. Escapowanie
                        // jest podstawową obroną (SimplePage.esc), CSP jest drugą warstwą.
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"))
                        // Identyfikator sesji autoryzacji jest w URL-u, więc Referer nie może wyjść.
                        .referrerPolicy(referrer -> referrer.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN)));
        return http.build();
    }

    /**
     * {@code withHttpOnlyFalse()} jest tu konieczne, bo formularze /login i /consent są
     * renderowane serwerowo, a token trafia do ukrytego pola — natomiast ciasteczko musi mieć
     * SameSite i Secure, których {@code CookieCsrfTokenRepository} domyślnie NIE ustawia.
     * Bez {@code secure} za terminatorem TLS ciasteczko szłoby otwartym tekstem.
     */
    private CookieCsrfTokenRepository cookieCsrfTokenRepository() {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> cookie.sameSite("Lax").secure(true));
        return repository;
    }
}
