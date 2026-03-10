package com.oauthserver.persistence.jpa;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.AuditEventEntry;
import com.oauthserver.core.port.AuditEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class AuditEventRepositoryAdapter implements AuditEventRepository {

    private final AuditEventJpaRepository jpaRepository;

    public AuditEventRepositoryAdapter(AuditEventJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    /**
     * REQUIRES_NEW: the audit trail MUST survive the rollback of the transaction it's
     * observing. The key case is {@code RefreshTokenFlow.handleReuse()} — it publishes
     * ReuseDetected and immediately throws OAuthException to reject the request. Without its
     * own transaction, the only trace of a detected refresh-token theft disappeared along with
     * that rollback (confirmed empirically on a real Postgres: rows_after_rollback=0). See
     * ADR-0005.
     */
    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void save(AuthEvent event) {
        jpaRepository.save(toEntity(event));
    }

    @Override
    public List<AuditEventEntry> findRecent(int limit) {
        return jpaRepository.findAllByOrderByOccurredAtDesc(PageRequest.of(0, limit)).stream()
                .map(e -> new AuditEventEntry(e.getEventType(), e.getClientId(), e.getUserId(), e.getMetadata(), e.getOccurredAt()))
                .toList();
    }

    private static AuditEventEntity toEntity(AuthEvent event) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        String type = event.type();
        String clientId = null;
        java.util.UUID userId = null;

        switch (event) {
            case AuthEvent.TokenIssued e -> {
                clientId = e.clientId();
                userId = parseUuid(e.userId());
                metadata.put("jti", e.jti());
                metadata.put("grantType", e.grantType());
            }
            case AuthEvent.TokenRevoked e -> {
                clientId = e.clientId();
                userId = parseUuid(e.userId());
                metadata.put("tokenType", e.tokenType());
                metadata.put("reason", e.reason());
            }
            case AuthEvent.ReuseDetected e -> {
                clientId = e.clientId();
                userId = parseUuid(e.userId());
                metadata.put("familyId", e.familyId().toString());
            }
            case AuthEvent.LoginFailed e -> metadata.put("username", e.username());
            case AuthEvent.LoginSucceeded e -> {
                userId = e.userId();
                metadata.put("username", e.username());
            }
            case AuthEvent.ConsentGranted e -> {
                clientId = e.clientId();
                userId = e.userId();
            }
            case AuthEvent.KeyRotated e -> {
                metadata.put("newKid", e.newKid());
                metadata.put("previousKid", e.previousKid());
            }
            case AuthEvent.KeyRetired e -> metadata.put("kid", e.kid());
        }
        return new AuditEventEntity(type, clientId, userId, metadata, event.at());
    }

    private static java.util.UUID parseUuid(String value) {
        return value != null ? java.util.UUID.fromString(value) : null;
    }
}
