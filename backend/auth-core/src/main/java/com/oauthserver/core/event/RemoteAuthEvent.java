package com.oauthserver.core.event;

/**
 * An {@link AuthEvent} that happened on ANOTHER instance and arrived over the
 * {@link ClusterEventBus}.
 * <p>
 * Deliberately a distinct type rather than a re-published {@code AuthEvent}: if remote events
 * re-entered the normal event stream, every instance would write its own audit row, increment
 * its own counter and log its own line for the same occurrence. Only the observers that are
 * genuinely per-instance — the signing-key cache and the SSE connections — listen for this.
 *
 * @param type       the {@link AuthEvent#type()} of the originating event
 * @param payloadJson the serialized payload, ready to be forwarded as-is
 */
public record RemoteAuthEvent(String type, String payloadJson) {
}
