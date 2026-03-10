package com.oauthserver.core.event;

/**
 * Delivery of an {@link AuthEvent} to the OTHER instances of the server.
 * <p>
 * Spring's {@code ApplicationEventPublisher} is process-local, which is correct for three of the
 * four {@link AuthEvent} observers: the audit row, the metric and the security-log line must be
 * written EXACTLY ONCE, by the instance that produced the event. Two observers have the opposite
 * requirement — they are per-instance caches and connections that every node has its own copy of:
 * <ul>
 *   <li>the signing-key cache. Rotation runs under a Postgres advisory lock, so exactly one
 *       instance rotates; the others never saw {@code KeyRotated} and, since that cache has no
 *       TTL, kept signing with the demoted key. Once it reached RETIRED, every token they had
 *       minted became unverifiable — a failure that only shows up as load-balancer-dependent
 *       {@code invalid_token} responses, and only after the next retirement job runs.</li>
 *   <li>the admin dashboard's SSE connections. An event produced on instance A never reached a
 *       dashboard connected to instance B, so what the operator saw depended on routing.</li>
 * </ul>
 * The payload crosses the wire already serialized: this port moves opaque strings, and the
 * module that owns the event format decides what they contain.
 */
public interface ClusterEventBus {

    /**
     * Publishes to every OTHER instance. The caller's own instance does not receive it back —
     * it has already handled the event locally.
     * <p>
     * Best-effort by design: a broadcast failure is logged, never propagated. Cross-instance
     * cache invalidation going missing must not be able to fail the token issuance that
     * triggered it (the caches carry a TTL for exactly this reason).
     */
    void broadcast(String type, String payloadJson);
}
