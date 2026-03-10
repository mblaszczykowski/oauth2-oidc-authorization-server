package com.oauthserver.app.config;

import org.junit.jupiter.api.Test;
import org.springframework.core.env.Environment;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * {@link SecretsGuard} is the only thing standing between a non-demo deployment and encrypting
 * every private signing key with a KEK published in this repository — and it had zero test
 * coverage before this class.
 */
class SecretsGuardTest {

    private static final String DEFAULT_PEPPER = "n3KxuG5OS6i1DFVpPfb9mK8hgTcb14T7Mbz/B1gLwzM=";
    private static final String DEFAULT_KEK = "cumGlGWc4qVnLew0QxNoTuvJ0oKMfCln4+YhOkv90Ec=";

    @Test
    void throwsWhenDefaultSecretIsUsedOutsideDemoProfile() {
        Environment environment = mock(Environment.class);
        when(environment.matchesProfiles("demo")).thenReturn(false);
        SecretsGuard guard = new SecretsGuard(properties(DEFAULT_PEPPER, DEFAULT_KEK), environment);

        assertThatThrownBy(guard::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("REFRESH_TOKEN_PEPPER");
    }

    @Test
    void doesNotThrowWhenSecretIsOverriddenOutsideDemoProfile() {
        Environment environment = mock(Environment.class);
        when(environment.matchesProfiles("demo")).thenReturn(false);
        SecretsGuard guard = new SecretsGuard(properties("a-real-operator-supplied-pepper", "a-real-operator-supplied-kek"),
                environment);

        assertThatCode(guard::afterPropertiesSet).doesNotThrowAnyException();
    }

    @Test
    void doesNotThrowWhenDefaultSecretIsUsedInDemoProfile() {
        Environment environment = mock(Environment.class);
        when(environment.matchesProfiles("demo")).thenReturn(true);
        SecretsGuard guard = new SecretsGuard(properties(DEFAULT_PEPPER, DEFAULT_KEK), environment);

        assertThatCode(guard::afterPropertiesSet).doesNotThrowAnyException();
    }

    private static OAuthProperties properties(String refreshTokenPepper, String signingKeyEncryptionSecret) {
        return new OAuthProperties("https://issuer.example", Duration.ofMinutes(10), Duration.ofMinutes(10),
                Duration.ofDays(14), Duration.ofDays(30), refreshTokenPepper, signingKeyEncryptionSecret,
                Duration.ofDays(1), Duration.ofMinutes(10), Duration.ofSeconds(60), Duration.ofDays(90),
                Duration.ofSeconds(90), Duration.ofMinutes(10), Duration.ofSeconds(5), false);
    }
}
