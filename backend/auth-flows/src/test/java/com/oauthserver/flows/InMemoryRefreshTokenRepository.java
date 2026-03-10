package com.oauthserver.flows;

import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.port.RefreshTokenRepository;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

final class InMemoryRefreshTokenRepository implements RefreshTokenRepository {

    private final Map<UUID, RefreshToken> tokens = new LinkedHashMap<>();

    @Override
    public RefreshToken save(RefreshToken token) {
        tokens.put(token.id(), token);
        return token;
    }

    @Override
    public Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash) {
        return tokens.values().stream().filter(t -> t.tokenHash().equals(tokenHash)).findFirst();
    }

    @Override
    public Optional<RefreshToken> findByTokenHash(String tokenHash) {
        return findByTokenHashForUpdate(tokenHash);
    }

    @Override
    public void markRevoked(UUID tokenId, RevocationReason reason) {
        RefreshToken existing = tokens.get(tokenId);
        tokens.put(tokenId, new RefreshToken(existing.id(), existing.tokenHash(), existing.familyId(),
                existing.parentTokenId(), existing.clientId(), existing.userId(), existing.scope(),
                existing.issuedAt(), existing.familyIssuedAt(), existing.authTime(), existing.expiresAt(), true, reason,
                existing.dpopKeyThumbprint()));
    }

    @Override
    public int revokeIndependently(UUID tokenId, RevocationReason reason) {
        markRevoked(tokenId, reason);
        return 1;
    }

    @Override
    public int revokeFamily(UUID familyId, RevocationReason reason) {
        int count = 0;
        for (RefreshToken token : tokens.values().stream().filter(t -> t.familyId().equals(familyId)).toList()) {
            if (!token.revoked()) {
                markRevoked(token.id(), reason);
                count++;
            }
        }
        return count;
    }

    boolean isFamilyFullyRevoked(UUID familyId) {
        return tokens.values().stream().filter(t -> t.familyId().equals(familyId)).allMatch(RefreshToken::revoked);
    }
}
