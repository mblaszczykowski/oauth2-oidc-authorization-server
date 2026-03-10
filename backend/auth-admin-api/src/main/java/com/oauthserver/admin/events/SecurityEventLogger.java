package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Third {@link AuthEvent} listener — security log. The whole backend previously had EXACTLY
 * three logger calls (all in the demo data seeder), so the only trace of security events was
 * the audit table — unreachable by an external SIEM, and silent whenever the database is down.
 * <p>
 * Level is deliberately differentiated: reuse detection and revocation are WARN (things
 * someone should react to), the rest is INFO.
 */
@Component
public class SecurityEventLogger {

    private static final Logger log = LoggerFactory.getLogger("security.audit");

    /** Isolated for the same reason as {@link AuditPersistenceListener}: a logging backend
     *  (a full disk, an unreachable log shipper) must never be able to fail a token issuance. */
    @EventListener
    public void onEvent(AuthEvent event) {
        try {
            write(event);
        } catch (RuntimeException e) {
            log.warn("Failed to write the security log entry for event type={}", event.type(), e);
        }
    }

    private void write(AuthEvent event) {
        switch (event) {
            case AuthEvent.ReuseDetected e -> log.warn(
                    "event={} clientId={} userId={} familyId={} — refresh token reuse detected, family revoked",
                    e.type(), e.clientId(), e.userId(), e.familyId());
            case AuthEvent.TokenRevoked e -> log.warn("event={} clientId={} userId={} tokenType={} reason={}",
                    e.type(), e.clientId(), e.userId(), e.tokenType(), e.reason());
            case AuthEvent.LoginFailed e -> log.warn("event={} username={}", e.type(), e.username());
            case AuthEvent.KeyRotated e -> log.info("event={} newKid={} previousKid={}",
                    e.type(), e.newKid(), e.previousKid());
            case AuthEvent.KeyRetired e -> log.info("event={} kid={}", e.type(), e.kid());
            case AuthEvent.TokenIssued e -> log.info("event={} clientId={} userId={} grantType={} jti={}",
                    e.type(), e.clientId(), e.userId(), e.grantType(), e.jti());
            case AuthEvent.LoginSucceeded e -> log.info("event={} username={} userId={}",
                    e.type(), e.username(), e.userId());
            case AuthEvent.ConsentGranted e -> log.info("event={} clientId={} userId={}",
                    e.type(), e.clientId(), e.userId());
        }
    }
}
