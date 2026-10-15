package com.oauthserver.web.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

@Configuration
public class WebSecurityConfig {

  @Bean
  public SecurityFilterChain filterChain(
      HttpSecurity http, ClientRedirectUriCorsConfigurationSource corsSource) throws Exception {
    http.cors(cors -> cors.configurationSource(corsSource))
        .csrf(
            csrf ->
                csrf.csrfTokenRepository(cookieCsrfTokenRepository())
                    .ignoringRequestMatchers(
                        "/authorize",
                        "/token",
                        "/token/introspect",
                        "/token/revoke",
                        "/device_authorization",
                        "/userinfo",
                        "/admin/**"))
        .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
        .sessionManagement(
            session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .headers(
            headers ->
                headers
                    .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                    .addHeaderWriter(
                        (request, response) -> {
                          String path = com.oauthserver.web.http.RequestPaths.of(request);
                          boolean docs =
                              path.startsWith("/swagger-ui") || path.startsWith("/v3/api-docs");
                          response.setHeader(
                              "Content-Security-Policy",
                              docs
                                  ? "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
                                  : "default-src 'none'; style-src 'unsafe-inline'; "
                                      + AuthorizationFormPolicy.directive(request)
                                      + " frame-ancestors 'none'");
                        })
                    .referrerPolicy(
                        referrer ->
                            referrer.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN)));
    return http.build();
  }

  private CookieCsrfTokenRepository cookieCsrfTokenRepository() {
    CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
    repository.setCookieCustomizer(cookie -> cookie.sameSite("Lax").secure(true));
    return repository;
  }
}
