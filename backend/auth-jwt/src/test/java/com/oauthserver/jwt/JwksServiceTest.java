package com.oauthserver.jwt;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class JwksServiceTest {

    private static final Clock CLOCK =
            Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC);

    private InMemorySigningKeyRepository repository;
    private SigningKeyFactory factory;

    @BeforeEach
    void setUp() {
        repository = new InMemorySigningKeyRepository();
        byte[] kek = new byte[32];
        new SecureRandom().nextBytes(kek);
        factory = new SigningKeyFactory(new AesGcmKeyEncryptionService(kek),
                Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC));
    }

    @Test
    void neverExposesPrivateKeyMaterial() {
        repository.save(factory.generate(SigningAlgorithm.RS256));

        @SuppressWarnings("unchecked")
        var keys = (java.util.List<java.util.Map<String, Object>>) new JwksService(repository, CLOCK)
                .currentJwkSet().get("keys");

        // The single most important invariant of the whole module — and it was never asserted anywhere.
        assertThat(keys).singleElement().satisfies(jwk -> {
            assertThat(jwk).containsKeys("kty", "n", "e", "kid");
            assertThat(jwk.keySet())
                    .as("no private RSA parameter may ever leave via JWKS")
                    .doesNotContain("d", "p", "q", "dp", "dq", "qi");
        });
    }

    @Test
    void publishesActiveAndRetiringKeysButNotRetiredOnes() {
        SigningKey active = factory.generate(SigningAlgorithm.RS256);
        repository.save(active);
        SigningKey retiring = factory.generate(SigningAlgorithm.RS256);
        repository.save(retiring);
        repository.updateStatus(retiring.kid(), SigningKeyStatus.RETIRING, Instant.parse("2026-08-24T10:00:00Z"));

        JwksService service = new JwksService(repository, CLOCK);
        assertThat(service.currentJwkSet().get("keys").toString()).contains(active.kid()).contains(retiring.kid());

        // RETIRED disappears from the JWKS — this is how rotation actually ends a key's life.
        repository.updateStatus(retiring.kid(), SigningKeyStatus.RETIRED, Instant.parse("2026-08-24T10:00:00Z"));
        service.invalidate();
        assertThat(service.currentJwkSet().get("keys").toString())
                .contains(active.kid())
                .doesNotContain(retiring.kid());
    }

    @Test
    void tagsEveryKeyForSignatureUse() {
        repository.save(factory.generate(SigningAlgorithm.RS256));

        // Plenty of RP libraries filter keys by use === "sig"; without this field they find zero.
        @SuppressWarnings("unchecked")
        var keys = (java.util.List<java.util.Map<String, Object>>) new JwksService(repository, CLOCK)
                .currentJwkSet().get("keys");
        assertThat(keys).singleElement().extracting(jwk -> jwk.get("use")).isEqualTo("sig");
    }
}
