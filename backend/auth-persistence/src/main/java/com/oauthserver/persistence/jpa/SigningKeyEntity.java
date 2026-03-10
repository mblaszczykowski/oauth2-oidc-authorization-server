package com.oauthserver.persistence.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

@Entity
@Table(name = "signing_keys")
public class SigningKeyEntity {

    @Id
    private String kid;

    @Column(nullable = false)
    private String algorithm;

    @Column(name = "public_key_jwk", nullable = false)
    private String publicKeyJwk;

    // Hibernate 7 maps byte[] on Postgres through large objects (oid/bigint, pg_largeobject)
    // by default regardless of @Lob — @JdbcTypeCode(VARBINARY) forces plain bytea, matching
    // the V1 migration's DDL. RSA/EC keys are at most a few KB, they don't need a LOB.
    @JdbcTypeCode(SqlTypes.VARBINARY)
    @Column(name = "private_key_enc", nullable = false)
    private byte[] privateKeyEncrypted;

    @Column(nullable = false)
    private String status;

    @Column(name = "active_from", nullable = false)
    private Instant activeFrom;

    @Column(name = "active_until")
    private Instant activeUntil;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected SigningKeyEntity() {
        // JPA
    }

    public SigningKeyEntity(String kid, String algorithm, String publicKeyJwk, byte[] privateKeyEncrypted,
                             String status, Instant activeFrom, Instant activeUntil, Instant createdAt) {
        this.kid = kid;
        this.algorithm = algorithm;
        this.publicKeyJwk = publicKeyJwk;
        this.privateKeyEncrypted = privateKeyEncrypted;
        this.status = status;
        this.activeFrom = activeFrom;
        this.activeUntil = activeUntil;
        this.createdAt = createdAt;
    }

    public String getKid() {
        return kid;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public String getPublicKeyJwk() {
        return publicKeyJwk;
    }

    public byte[] getPrivateKeyEncrypted() {
        return privateKeyEncrypted;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public Instant getActiveFrom() {
        return activeFrom;
    }

    public Instant getActiveUntil() {
        return activeUntil;
    }

    public void setActiveUntil(Instant activeUntil) {
        this.activeUntil = activeUntil;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
