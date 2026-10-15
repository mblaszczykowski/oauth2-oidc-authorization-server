package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.port.RefreshTokenRepository;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
public class RefreshTokenRepositoryAdapter implements RefreshTokenRepository {

  private final RefreshTokenJpaRepository jpaRepository;
  private final JdbcTemplate jdbcTemplate;

  public RefreshTokenRepositoryAdapter(
      RefreshTokenJpaRepository jpaRepository, JdbcTemplate jdbcTemplate) {
    this.jpaRepository = jpaRepository;
    this.jdbcTemplate = jdbcTemplate;
  }

  @Override
  public RefreshToken save(RefreshToken token) {
    RefreshTokenEntity entity =
        new RefreshTokenEntity(
            token.id(),
            token.tokenHash(),
            token.familyId(),
            token.parentTokenId(),
            token.clientId(),
            token.userId(),
            token.scope().toArray(String[]::new),
            token.issuedAt(),
            token.familyIssuedAt(),
            token.authTime(),
            token.expiresAt(),
            token.revoked(),
            token.revokedReason() != null ? token.revokedReason().name() : null);
    return toDomain(jpaRepository.save(entity));
  }

  @Override
  @Transactional(propagation = Propagation.MANDATORY)
  public Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash) {
    var families =
        jdbcTemplate.queryForList(
            "SELECT family_id FROM refresh_tokens WHERE token_hash = ?", UUID.class, tokenHash);
    if (families.isEmpty()) {
      return Optional.empty();
    }
    lockFamily(families.getFirst());
    return jpaRepository
        .findByTokenHashForUpdate(tokenHash)
        .map(RefreshTokenRepositoryAdapter::toDomain);
  }

  @Override
  public Optional<RefreshToken> findByTokenHash(String tokenHash) {
    return jpaRepository.findByTokenHash(tokenHash).map(RefreshTokenRepositoryAdapter::toDomain);
  }

  @Override
  public void markRevoked(UUID tokenId, RevocationReason reason) {
    RefreshTokenEntity entity =
        jpaRepository
            .findById(tokenId)
            .orElseThrow(
                () -> new IllegalArgumentException("Unknown refresh token id: " + tokenId));
    entity.setRevoked(true);
    entity.setRevokedReason(reason.name());
    jpaRepository.save(entity);
  }

  @Override
  public int revokeIndependently(UUID tokenId, RevocationReason reason) {
    return jpaRepository.revokeIndependently(tokenId, reason.name());
  }

  @Override
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public int revokeFamily(UUID familyId, RevocationReason reason) {
    lockFamily(familyId);
    return jpaRepository.revokeFamily(familyId, reason.name());
  }

  @Override
  @Transactional(propagation = Propagation.MANDATORY)
  public int revokeFamilyInCurrentTransaction(UUID familyId, RevocationReason reason) {
    lockFamily(familyId);
    return jpaRepository.revokeFamily(familyId, reason.name());
  }

  private void lockFamily(UUID familyId) {
    jdbcTemplate.query(
        "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", rs -> {}, familyId.toString());
  }

  private static RefreshToken toDomain(RefreshTokenEntity entity) {
    Set<String> scope = Set.copyOf(Arrays.asList(entity.getScope()));
    RevocationReason reason =
        entity.getRevokedReason() != null
            ? RevocationReason.valueOf(entity.getRevokedReason())
            : null;
    return new RefreshToken(
        entity.getId(),
        entity.getTokenHash(),
        entity.getFamilyId(),
        entity.getParentTokenId(),
        entity.getClientId(),
        entity.getUserId(),
        scope,
        entity.getIssuedAt(),
        entity.getFamilyIssuedAt(),
        entity.getAuthTime(),
        entity.getExpiresAt(),
        entity.isRevoked(),
        reason);
  }
}
