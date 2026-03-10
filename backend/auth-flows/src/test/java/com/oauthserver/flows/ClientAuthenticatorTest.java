package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.SecretVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

class ClientAuthenticatorTest {

    private InMemoryClientRepository clientRepository;
    private AtomicInteger secretVerifierInvocations;
    private ClientAuthenticator authenticator;

    @BeforeEach
    void setUp() {
        clientRepository = new InMemoryClientRepository();
        secretVerifierInvocations = new AtomicInteger();

        // Same shape as PlainSecretVerifier, but counts how many times matches() actually
        // runs — that count is what proves the timing fix: it must be the same whether the
        // client_id is unknown or known-but-wrong.
        SecretVerifier countingVerifier = new SecretVerifier() {
            @Override
            public boolean matches(String rawSecret, String encodedHash) {
                secretVerifierInvocations.incrementAndGet();
                return rawSecret != null && rawSecret.equals(encodedHash);
            }

            @Override
            public String encode(String rawSecret) {
                return rawSecret;
            }
        };
        authenticator = new ClientAuthenticator(clientRepository, countingVerifier);

        clientRepository.add(new Client("confidential-client", "secret123", "Confidential", true,
                Set.of("https://app.example.com/callback"), Set.of(GrantType.CLIENT_CREDENTIALS),
                Set.of("openid"), TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, Instant.now(), Instant.now()));
        clientRepository.add(new Client("public-client", null, "Public", false,
                Set.of("https://app.example.com/callback"), Set.of(GrantType.AUTHORIZATION_CODE),
                Set.of("openid"), TokenEndpointAuthMethod.NONE, Instant.now(), Instant.now()));
    }

    @Test
    void authenticatesAConfidentialClientWithTheCorrectSecret() {
        Client client = authenticator.authenticate("confidential-client", "secret123");

        assertThat(client.clientId()).isEqualTo("confidential-client");
    }

    @Test
    void authenticatesAPublicClientWithoutASecret() {
        Client client = authenticator.authenticate("public-client", null);

        assertThat(client.clientId()).isEqualTo("public-client");
    }

    @Test
    void unknownClientIdAndWrongSecretForAKnownConfidentialClientProduceTheSameErrorCodeAndMessage() {
        Throwable unknownClient = catchThrowable(() -> authenticator.authenticate("no-such-client", "whatever"));
        Throwable wrongSecret = catchThrowable(() -> authenticator.authenticate("confidential-client", "totally-wrong"));

        assertThat(unknownClient).isInstanceOfSatisfying(OAuthException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_CLIENT));
        assertThat(wrongSecret).isInstanceOfSatisfying(OAuthException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_CLIENT));
        // Not just the same "error" field — the exact same message, so error_description can't
        // be used to tell the two cases apart either.
        assertThat(unknownClient.getMessage()).isEqualTo(wrongSecret.getMessage());
    }

    @Test
    void theSecretVerifierRunsExactlyOnceEvenWhenTheClientIdIsUnknown() {
        // This is the regression test for the timing oracle: before the fix, an unknown
        // client_id short-circuited before ever calling the (Argon2id-cost) verifier, while a
        // known confidential client with a wrong secret always paid that cost — a response-time
        // signal for whether a given client_id is registered. Now both paths always verify
        // against a hash (real or dummy), so the verifier call count is identical.
        assertThatThrownBy(() -> authenticator.authenticate("no-such-client", "whatever"))
                .isInstanceOf(OAuthException.class);
        int callsForUnknownClient = secretVerifierInvocations.get();

        secretVerifierInvocations.set(0);
        assertThatThrownBy(() -> authenticator.authenticate("confidential-client", "totally-wrong"))
                .isInstanceOf(OAuthException.class);
        int callsForWrongSecret = secretVerifierInvocations.get();

        assertThat(callsForUnknownClient).isEqualTo(1);
        assertThat(callsForWrongSecret).isEqualTo(1);
    }

    @Test
    void aPublicClientIsRejectedByAuthenticateConfidential() {
        assertThatThrownBy(() -> authenticator.authenticateConfidential("public-client", null))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_CLIENT));
    }

    @Test
    void aBlankClientIdIsRejected() {
        assertThatThrownBy(() -> authenticator.authenticate("", "whatever"))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_CLIENT));
    }
}
