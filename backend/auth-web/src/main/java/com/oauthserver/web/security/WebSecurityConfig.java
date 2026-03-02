package com.oauthserver.web.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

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
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .ignoringRequestMatchers("/token", "/token/introspect", "/token/revoke",
                                "/userinfo", "/admin/**", "/.well-known/**"))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .headers(headers -> headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny));
        return http.build();
    }
}
