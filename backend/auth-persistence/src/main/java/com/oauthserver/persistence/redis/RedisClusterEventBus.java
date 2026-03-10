package com.oauthserver.persistence.redis;

import com.oauthserver.core.event.ClusterEventBus;
import com.oauthserver.core.event.RemoteAuthEvent;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * {@link ClusterEventBus} over Valkey pub/sub — the same instance the sessions, the jti
 * blacklist and the rate-limit buckets already live in, so this adds no new infrastructure.
 * <p>
 * Pub/sub rather than a stream: these messages are cache invalidations and dashboard updates.
 * They are worthless once stale, nobody replays them, and an instance that was down while one
 * was published converges anyway — the signing-key cache re-reads on its TTL and the dashboard
 * is a live view, not a log. The durable record of what happened is the {@code audit_events}
 * table, which is written independently on the originating instance.
 */
@Component
public class RedisClusterEventBus implements ClusterEventBus, MessageListener {

    private static final Logger log = LoggerFactory.getLogger(RedisClusterEventBus.class);

    private static final String CHANNEL = RedisKeys.prefix("cluster") + "events";

    /**
     * ASCII unit separator (0x1F). Safe as a field delimiter because it cannot appear unescaped
     * in any of the three fields: a UUID is hex and dashes, an event type is an uppercase
     * identifier, and JSON escapes every control character below 0x20.
     */
    private static final char SEPARATOR = (char) 0x1F;

    /**
     * Identifies THIS process. Redis pub/sub delivers a message to every subscriber including
     * the publisher, so without this check each instance would immediately re-handle its own
     * broadcast — harmless for cache invalidation, but it would double every row on the admin
     * dashboard.
     */
    private final String originId = UUID.randomUUID().toString();

    private final StringRedisTemplate redisTemplate;
    private final ApplicationEventPublisher localPublisher;
    private final RedisMessageListenerContainer container;

    public RedisClusterEventBus(StringRedisTemplate redisTemplate,
                                 ApplicationEventPublisher localPublisher,
                                 RedisConnectionFactory connectionFactory) {
        this.redisTemplate = redisTemplate;
        this.localPublisher = localPublisher;
        this.container = new RedisMessageListenerContainer();
        this.container.setConnectionFactory(connectionFactory);
    }

    @PostConstruct
    void subscribe() {
        try {
            container.addMessageListener(this, ChannelTopic.of(CHANNEL));
            container.afterPropertiesSet();
            container.start();
            log.info("Cluster event bus subscribed to {} as origin {}", CHANNEL, originId);
        } catch (RuntimeException e) {
            // Startup must not hinge on the bus. Everything it carries is a cache invalidation
            // that each instance also reaches on its own TTL, so an unreachable Valkey here means
            // slower convergence — refusing to boot over it would turn a degraded optimisation
            // into a total outage. The container retries the subscription on its own recovery
            // interval once Valkey answers again.
            log.warn("Cluster event bus could not subscribe to {} at startup — instances will "
                    + "converge on their cache TTL until it recovers", CHANNEL, e);
        }
    }

    @PreDestroy
    void unsubscribe() {
        try {
            container.stop();
            container.destroy();
        } catch (Exception e) {
            // Shutdown-path only: the process is going away and the subscription dies with the
            // connection regardless, so this is worth a line in the log and nothing more.
            log.warn("Failed to shut the cluster event bus subscription down cleanly", e);
        }
    }

    @Override
    public void broadcast(String type, String payloadJson) {
        try {
            redisTemplate.convertAndSend(CHANNEL, originId + SEPARATOR + type + SEPARATOR + payloadJson);
        } catch (RuntimeException e) {
            // Best effort, per the port's contract: every cache this feeds also has a TTL, so a
            // dropped broadcast costs freshness, never correctness. Failing the request that
            // published the event would be a far worse trade.
            log.warn("Failed to broadcast {} to the cluster — other instances will converge on "
                    + "their cache TTL instead", type, e);
        }
    }

    @Override
    public void onMessage(Message message, byte[] pattern) {
        String body = new String(message.getBody(), StandardCharsets.UTF_8);

        int firstSeparator = body.indexOf(SEPARATOR);
        int secondSeparator = firstSeparator < 0 ? -1 : body.indexOf(SEPARATOR, firstSeparator + 1);
        if (secondSeparator < 0) {
            log.warn("Ignoring a malformed message on {}", CHANNEL);
            return;
        }

        if (originId.equals(body.substring(0, firstSeparator))) {
            return; // our own broadcast, already handled locally
        }

        String type = body.substring(firstSeparator + 1, secondSeparator);
        String payloadJson = body.substring(secondSeparator + 1);
        localPublisher.publishEvent(new RemoteAuthEvent(type, payloadJson));
    }
}
