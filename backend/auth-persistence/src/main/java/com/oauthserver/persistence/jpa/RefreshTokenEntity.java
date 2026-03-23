package com.oauthserver.persistence.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "refresh_tokens")
public class RefreshTokenEntity implements Persistable<UUID> {

  @Id private UUID id;

  @Column(name = "token_hash", nullable = false, unique = true)
  private String tokenHash;

  @Column(name = "family_id", nullable = false)
  private UUID familyId;

  @Column(name = "parent_token_id")
  private UUID parentTokenId;

  @Column(name = "client_id", nullable = false)
  private String clientId;

  @Column(name = "user_id", nullable = false)
  private UUID userId;

  @JdbcTypeCode(SqlTypes.ARRAY)
  @Column(nullable = false, columnDefinition = "text[]")
  private String[] scope;

  @Column(name = "issued_at", nullable = false)
  private Instant issuedAt;

  @Column(name = "family_issued_at", nullable = false)
  private Instant familyIssuedAt;

  @Column(name = "auth_time", nullable = false)
  private Instant authTime;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(nullable = false)
  private boolean revoked;

  @Column(name = "revoked_reason")
  private String revokedReason;

  @Transient private boolean isNew = true;

  protected RefreshTokenEntity() {}

  public RefreshTokenEntity(
      UUID id,
      String tokenHash,
      UUID familyId,
      UUID parentTokenId,
      String clientId,
      UUID userId,
      String[] scope,
      Instant issuedAt,
      Instant familyIssuedAt,
      Instant authTime,
      Instant expiresAt,
      boolean revoked,
      String revokedReason) {
    this.id = id;
    this.tokenHash = tokenHash;
    this.familyId = familyId;
    this.parentTokenId = parentTokenId;
    this.clientId = clientId;
    this.userId = userId;
    this.scope = scope;
    this.issuedAt = issuedAt;
    this.familyIssuedAt = familyIssuedAt;
    this.authTime = authTime;
    this.expiresAt = expiresAt;
    this.revoked = revoked;
    this.revokedReason = revokedReason;
  }

  @Override
  public UUID getId() {
    return id;
  }

  @Override
  public boolean isNew() {
    return isNew;
  }

  @PostLoad
  @PostPersist
  void markNotNew() {
    isNew = false;
  }

  public String getTokenHash() {
    return tokenHash;
  }

  public UUID getFamilyId() {
    return familyId;
  }

  public UUID getParentTokenId() {
    return parentTokenId;
  }

  public String getClientId() {
    return clientId;
  }

  public UUID getUserId() {
    return userId;
  }

  public String[] getScope() {
    return scope;
  }

  public Instant getIssuedAt() {
    return issuedAt;
  }

  public Instant getFamilyIssuedAt() {
    return familyIssuedAt;
  }

  public Instant getExpiresAt() {
    return expiresAt;
  }

  public boolean isRevoked() {
    return revoked;
  }

  public void setRevoked(boolean revoked) {
    this.revoked = revoked;
  }

  public String getRevokedReason() {
    return revokedReason;
  }

  public void setRevokedReason(String revokedReason) {
    this.revokedReason = revokedReason;
  }

  public Instant getAuthTime() {
    return authTime;
  }
}
