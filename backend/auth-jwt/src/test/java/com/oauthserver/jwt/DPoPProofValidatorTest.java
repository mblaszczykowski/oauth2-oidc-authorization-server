package com.oauthserver.jwt;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DPoPProofValidatorTest {

    private static final String HTU = "https://auth.test/token";
    private static final Instant NOW = Instant.parse("2026-08-24T10:00:00Z");

    private Clock clock;
    private DPoPProofValidator validator;
    private ECKey clientKey;

    @BeforeEach
    void setUp() throws Exception {
        clock = Clock.fixed(NOW, ZoneOffset.UTC);
        validator = new DPoPProofValidator(clock);
        clientKey = new ECKeyGenerator(Curve.P_256).keyID("client-key").generate();
    }

    @Test
    void aWellFormedProofYieldsTheThumbprintOfTheKeyThatSignedIt() throws Exception {
        String proof = proof(clientKey, "POST", HTU, NOW, null);

        DPoPProof validated = validator.validate(proof, "POST", HTU, null);

        assertThat(validated.keyThumbprint()).isEqualTo(clientKey.toPublicJWK().computeThumbprint().toString());
        assertThat(validated.jwtId()).isNotBlank();
    }

    @Test
    void aProofSignedByADifferentKeyThanItAdvertisesIsRejected() throws Exception {
        ECKey otherKey = new ECKeyGenerator(Curve.P_256).generate();
        // Advertise our key in the header but sign with someone else's: the signature check is
        // the only thing standing between "presented a public key" and "proved possession of it".
        SignedJWT forged = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("dpop+jwt"))
                        .jwk(clientKey.toPublicJWK())
                        .build(),
                claims("POST", HTU, NOW, null));
        forged.sign(new ECDSASigner(otherKey));

        assertThatThrownBy(() -> validator.validate(forged.serialize(), "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class);
    }

    /**
     * A proof whose header ships the client's PRIVATE key demonstrates nothing. It cannot be
     * built through the Nimbus API at all — both the header builder and the header parser refuse
     * it — so it has to be assembled by hand to test that it is genuinely rejected rather than
     * merely inconvenient to produce. This is what makes the absence of an explicit isPrivate()
     * check in the validator safe; if a Nimbus upgrade ever relaxed it, this test fails.
     */
    @Test
    void aProofCarryingPrivateKeyMaterialIsRejected() throws Exception {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("typ", "dpop+jwt");
        header.put("jwk", clientKey.toJSONObject()); // private members included

        String encodedHeader = Base64URL.encode(JSONObjectUtils.toJSONString(header)).toString();
        String encodedClaims = Base64URL.encode(claims("POST", HTU, NOW, null).toString()).toString();
        Base64URL signature = new ECDSASigner(clientKey).sign(
                JWSHeader.parse(new Base64URL(Base64URL.encode(JSONObjectUtils.toJSONString(
                        Map.of("alg", "ES256", "typ", "dpop+jwt", "jwk", clientKey.toPublicJWK().toJSONObject()))).toString())),
                (encodedHeader + "." + encodedClaims).getBytes(StandardCharsets.UTF_8));

        String handBuilt = encodedHeader + "." + encodedClaims + "." + signature;

        assertThatThrownBy(() -> validator.validate(handBuilt, "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class);
    }

    @Test
    void aSymmetricallySignedProofIsRejected() throws Exception {
        // An HMAC "proof" demonstrates nothing: the verifying key is the signing key, and the
        // attacker supplies both.
        OctetSequenceKey secret = new OctetSequenceKeyGenerator(256).generate();
        SignedJWT symmetric = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .type(new JOSEObjectType("dpop+jwt"))
                        .jwk(secret.toPublicJWK())
                        .build(),
                claims("POST", HTU, NOW, null));
        symmetric.sign(new MACSigner(secret));

        assertThatThrownBy(() -> validator.validate(symmetric.serialize(), "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class);
    }

    @Test
    void aProofWithoutTheDpopTypeIsRejected() throws Exception {
        SignedJWT untyped = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).jwk(clientKey.toPublicJWK()).build(),
                claims("POST", HTU, NOW, null));
        untyped.sign(new ECDSASigner(clientKey));

        assertThatThrownBy(() -> validator.validate(untyped.serialize(), "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class)
                .hasMessageContaining("dpop+jwt");
    }

    @Test
    void aProofMadeForADifferentMethodOrUriIsRejected() throws Exception {
        String proof = proof(clientKey, "POST", HTU, NOW, null);

        assertThatThrownBy(() -> validator.validate(proof, "GET", HTU, null))
                .isInstanceOf(DPoPValidationException.class).hasMessageContaining("htm");
        assertThatThrownBy(() -> validator.validate(proof, "POST", "https://auth.test/userinfo", null))
                .isInstanceOf(DPoPValidationException.class).hasMessageContaining("htu");
    }

    @Test
    void aStaleProofIsRejected() throws Exception {
        String proof = proof(clientKey, "POST", HTU, NOW.minus(Duration.ofMinutes(5)), null);

        assertThatThrownBy(() -> validator.validate(proof, "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class)
                .hasMessageContaining("iat");
    }

    @Test
    void aResourceProofMustBeBoundToTheTokenItIsPresentedWith() throws Exception {
        String accessToken = "the-access-token";
        String matching = proof(clientKey, "GET", "https://auth.test/userinfo", NOW,
                DPoPProofValidator.accessTokenHash(accessToken));
        String forAnotherToken = proof(clientKey, "GET", "https://auth.test/userinfo", NOW,
                DPoPProofValidator.accessTokenHash("a-different-token"));

        assertThat(validator.validate(matching, "GET", "https://auth.test/userinfo", accessToken)).isNotNull();

        // Without ath, a proof captured from one call could be paired with any other stolen token.
        assertThatThrownBy(() -> validator.validate(forAnotherToken, "GET", "https://auth.test/userinfo", accessToken))
                .isInstanceOf(DPoPValidationException.class).hasMessageContaining("ath");
    }

    @Test
    void aResourceProofWithNoAthAtAllIsRejected() throws Exception {
        String proof = proof(clientKey, "GET", "https://auth.test/userinfo", NOW, null);

        assertThatThrownBy(() -> validator.validate(proof, "GET", "https://auth.test/userinfo", "the-access-token"))
                .isInstanceOf(DPoPValidationException.class).hasMessageContaining("ath");
    }

    @Test
    void anRsaProofIsAcceptedToo() throws Exception {
        RSAKey rsaKey = new RSAKeyGenerator(2048).generate();
        SignedJWT rsaProof = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(new JOSEObjectType("dpop+jwt"))
                        .jwk(rsaKey.toPublicJWK())
                        .build(),
                claims("POST", HTU, NOW, null));
        rsaProof.sign(new RSASSASigner(rsaKey));

        assertThat(validator.validate(rsaProof.serialize(), "POST", HTU, null).keyThumbprint())
                .isEqualTo(rsaKey.toPublicJWK().computeThumbprint().toString());
    }

    @Test
    void aMissingOrMalformedProofIsRejected() {
        assertThatThrownBy(() -> validator.validate(null, "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class);
        assertThatThrownBy(() -> validator.validate("not-a-jwt", "POST", HTU, null))
                .isInstanceOf(DPoPValidationException.class);
    }

    // ---------------------------------------------------------------- helpers

    private static String proof(ECKey key, String htm, String htu, Instant issuedAt, String ath) throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("dpop+jwt"))
                        .jwk(key.toPublicJWK())
                        .build(),
                claims(htm, htu, issuedAt, ath));
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    private static JWTClaimsSet claims(String htm, String htu, Instant issuedAt, String ath) {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(issuedAt))
                .claim("htm", htm)
                .claim("htu", htu);
        if (ath != null) {
            builder.claim("ath", ath);
        }
        return builder.build();
    }
}
