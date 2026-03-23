package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Consent;
import com.oauthserver.core.port.ConsentRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Component
public class ConsentRepositoryAdapter implements ConsentRepository {

    private final ConsentJpaRepository jpaRepository;

    public ConsentRepositoryAdapter(ConsentJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    /**
     * Upsert by natural key. The table has {@code UNIQUE (user_id, client_id)}, and the entity
     * has an externally-assigned {@code @Id} with no generator — so {@code save()} with a fresh
     * UUID would always take the INSERT path and violate the constraint if a row already exists.
     * Reachable in normal use: consent expires after 90 days, or the client asks for a wider
     * scope than previously granted — the consent form is shown again, and approving it would
     * otherwise end in a 500 (duplicate key value violates unique constraint).
     * <p>
     * The same pattern as in {@link ClientRepositoryAdapter#save} — present there, missing here.
     * <p>
     * TOCTOU: the find above and the save below are two independent calls, each auto-committing
     * its own transaction — not one atomic unit. Two concurrent consent grants for the same
     * (user, client) — a double-click, two tabs — can both see "no existing row" from the find
     * and both attempt an INSERT; the unique constraint lets exactly one through, and the loser
     * would throw {@link DataIntegrityViolationException} straight out of this method, surfacing
     * to the user as a generic {@code server_error} for what was, from their side, a
     * successful consent. We catch it and reconcile with whichever row won instead. Deliberately
     * NOT wrapped in one {@code @Transactional} block: on Postgres, a constraint violation aborts
     * the current transaction, and any further statement inside that SAME transaction — including
     * the recovery read below — would fail with "current transaction is aborted, commands ignored
     * until end of transaction block". Letting the failed insert's own (separate) transaction roll
     * back cleanly first, then issuing a fresh read/update pair, avoids that trap entirely.
     */
    @Override
    public Consent save(Consent consent) {
        Optional<ConsentEntity> existing = jpaRepository.findByUserIdAndClientId(consent.userId(), consent.clientId());
        if (existing.isPresent()) {
            return toDomain(jpaRepository.save(entity(existing.get().getId(), consent)));
        }
        try {
            return toDomain(jpaRepository.save(entity(consent.id(), consent)));
        } catch (DataIntegrityViolationException raceLost) {
            UUID winnerId = jpaRepository.findByUserIdAndClientId(consent.userId(), consent.clientId())
                    .map(ConsentEntity::getId)
                    .orElseThrow(() -> raceLost);
            return toDomain(jpaRepository.save(entity(winnerId, consent)));
        }
    }

    private static ConsentEntity entity(UUID id, Consent consent) {
        return new ConsentEntity(id, consent.userId(), consent.clientId(),
                consent.scope().toArray(String[]::new), consent.grantedAt(), consent.expiresAt());
    }

    @Override
    public Optional<Consent> findByUserAndClient(UUID userId, String clientId) {
        return jpaRepository.findByUserIdAndClientId(userId, clientId).map(ConsentRepositoryAdapter::toDomain);
    }

    private static Consent toDomain(ConsentEntity entity) {
        return new Consent(entity.getId(), entity.getUserId(), entity.getClientId(),
                Set.copyOf(Arrays.asList(entity.getScope())), entity.getGrantedAt(), entity.getExpiresAt());
    }
}
