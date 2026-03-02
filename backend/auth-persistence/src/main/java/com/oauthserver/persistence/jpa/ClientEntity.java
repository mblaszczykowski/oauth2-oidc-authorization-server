package com.oauthserver.persistence.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "clients")
public class ClientEntity {

    @Id
    @GeneratedValue
    private UUID id;

    @Column(name = "client_id", nullable = false, unique = true)
    private String clientId;

    @Column(name = "client_secret_hash")
    private String clientSecretHash;

    @Column(nullable = false)
    private String name;

    @Column(name = "is_confidential", nullable = false)
    private boolean confidential;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "redirect_uris", nullable = false, columnDefinition = "text[]")
    private String[] redirectUris;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "allowed_grant_types", nullable = false, columnDefinition = "text[]")
    private String[] allowedGrantTypes;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "allowed_scopes", nullable = false, columnDefinition = "text[]")
    private String[] allowedScopes;

    @Column(name = "token_endpoint_auth_method", nullable = false)
    private String tokenEndpointAuthMethod;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected ClientEntity() {
        // JPA
    }

    public ClientEntity(UUID id, String clientId, String clientSecretHash, String name, boolean confidential,
                         String[] redirectUris, String[] allowedGrantTypes, String[] allowedScopes,
                         String tokenEndpointAuthMethod, Instant createdAt, Instant updatedAt) {
        this.id = id;
        this.clientId = clientId;
        this.clientSecretHash = clientSecretHash;
        this.name = name;
        this.confidential = confidential;
        this.redirectUris = redirectUris;
        this.allowedGrantTypes = allowedGrantTypes;
        this.allowedScopes = allowedScopes;
        this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public UUID getId() {
        return id;
    }

    public String getClientId() {
        return clientId;
    }

    public String getClientSecretHash() {
        return clientSecretHash;
    }

    public String getName() {
        return name;
    }

    public boolean isConfidential() {
        return confidential;
    }

    public String[] getRedirectUris() {
        return redirectUris;
    }

    public String[] getAllowedGrantTypes() {
        return allowedGrantTypes;
    }

    public String[] getAllowedScopes() {
        return allowedScopes;
    }

    public String getTokenEndpointAuthMethod() {
        return tokenEndpointAuthMethod;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
