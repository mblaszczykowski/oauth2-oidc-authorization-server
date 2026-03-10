package com.oauthserver.core.port;

import com.oauthserver.core.model.PushedAuthorizationRequest;

import java.time.Duration;
import java.util.Optional;

/**
 * Short-lived storage for RFC 9126 pushed authorization requests, backed by Valkey
 * (key {@code par:{request_uri}}) — the same reasoning as {@link AuthorizationSessionStore}:
 * this state is measured in seconds and must never outlive a restart.
 */
public interface PushedAuthorizationRequestStore {

    void save(PushedAuthorizationRequest request, Duration ttl);

    /**
     * Atomically fetches and removes the request.
     * <p>
     * RFC 9126 §4 requires a {@code request_uri} to be single-use. Read-then-delete would let
     * two concurrent {@code /authorize} calls both observe the same pushed request, so the
     * removal has to be part of the read — the same reasoning as
     * {@link AuthorizationCodeRepository#consumeByCodeHash}, one layer earlier in the flow.
     */
    Optional<PushedAuthorizationRequest> consume(String requestUri);
}
