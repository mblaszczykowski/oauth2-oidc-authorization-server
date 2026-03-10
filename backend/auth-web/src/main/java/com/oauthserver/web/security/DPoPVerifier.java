package com.oauthserver.web.security;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.port.DPoPProofReplayStore;
import com.oauthserver.jwt.DPoPProof;
import com.oauthserver.jwt.DPoPProofValidator;
import com.oauthserver.jwt.DPoPValidationException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * The HTTP-facing half of RFC 9449: turns a {@code DPoP} request header into the key thumbprint
 * the caller has proved it holds, and refuses a proof that has been seen before.
 * <p>
 * Validation (is the proof well-formed, signed, and about THIS request?) lives in auth-jwt, which
 * knows about JOSE; replay lives in a Valkey-backed port, so the guarantee holds across
 * instances. This class exists so the two are always applied together — a validated proof that
 * nobody recorded is a proof that can be replayed, and the two call sites below would otherwise
 * each have to remember that.
 */
@Component
public class DPoPVerifier {

    /**
     * How long a {@code jti} is remembered. Must comfortably exceed the validator's accepted
     * {@code iat} window: once a proof is too old to be accepted on freshness grounds, there is
     * nothing left to replay, and keeping the entry longer only grows the store.
     */
    private static final Duration REPLAY_MEMORY = Duration.ofMinutes(5);

    private final DPoPProofValidator validator;
    private final DPoPProofReplayStore replayStore;
    private final String issuer;

    public DPoPVerifier(DPoPProofValidator validator, DPoPProofReplayStore replayStore,
                         @Value("${oauth.issuer}") String issuer) {
        this.validator = validator;
        this.replayStore = replayStore;
        this.issuer = issuer;
    }

    /**
     * Token endpoint: there is no access token yet, so the proof only has to be about this
     * request. Returns the thumbprint to bind the issued tokens to.
     *
     * @return {@code null} when the client sent no proof, i.e. it wants plain bearer tokens
     */
    public String verifyAtTokenEndpoint(String proofHeader) {
        if (proofHeader == null) {
            return null;
        }
        return verify(proofHeader, "POST", issuer + "/token", null).keyThumbprint();
    }

    /**
     * Resource endpoint: the proof must additionally be about the exact access token presented
     * with it, via {@code ath}. Without that check a proof captured from one call could be
     * paired with a different stolen token.
     */
    public String verifyForResource(String proofHeader, String method, String path, String accessToken) {
        return verify(proofHeader, method, issuer + path, accessToken).keyThumbprint();
    }

    private DPoPProof verify(String proofHeader, String method, String uri, String accessToken) {
        DPoPProof proof;
        try {
            proof = validator.validate(proofHeader, method, uri, accessToken);
        } catch (DPoPValidationException e) {
            throw new OAuthException(OAuthErrorCode.INVALID_DPOP_PROOF, e.getMessage());
        }

        if (!replayStore.registerIfUnseen(proof.jwtId(), REPLAY_MEMORY)) {
            throw new OAuthException(OAuthErrorCode.INVALID_DPOP_PROOF, "DPoP proof has already been used");
        }
        return proof;
    }
}
