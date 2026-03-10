package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Component
public class ClientRepositoryAdapter implements ClientRepository {

    private final ClientJpaRepository jpaRepository;

    public ClientRepositoryAdapter(ClientJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public Optional<Client> findByClientId(String clientId) {
        return jpaRepository.findByClientId(clientId).map(ClientRepositoryAdapter::toDomain);
    }

    @Override
    public List<Client> findAll() {
        return jpaRepository.findAll().stream().map(ClientRepositoryAdapter::toDomain).toList();
    }

    /**
     * Upsert by natural key — same shape, and same TOCTOU race, as
     * {@link ConsentRepositoryAdapter#save}: find-then-save is two independent auto-committing
     * calls, and {@code client_id} has its own {@code UNIQUE} constraint (see ClientEntity).
     * Much lower risk here since {@code client_id} is randomly generated, not user-chosen, so a
     * lost race requires two concurrent saves landing on an already-existing client — but the
     * failure mode is identical if it ever happens, so it gets the identical fix, for
     * consistency and because "much lower risk" isn't "zero risk".
     */
    @Override
    public Client save(Client client) {
        UUID existingId = jpaRepository.findByClientId(client.clientId()).map(ClientEntity::getId).orElse(null);
        if (existingId != null) {
            return toDomain(jpaRepository.save(entity(existingId, client)));
        }
        try {
            return toDomain(jpaRepository.save(entity(null, client)));
        } catch (DataIntegrityViolationException raceLost) {
            UUID winnerId = jpaRepository.findByClientId(client.clientId())
                    .map(ClientEntity::getId)
                    .orElseThrow(() -> raceLost);
            return toDomain(jpaRepository.save(entity(winnerId, client)));
        }
    }

    private static ClientEntity entity(UUID id, Client client) {
        return new ClientEntity(id, client.clientId(), client.clientSecretHash(), client.name(),
                client.confidential(), client.redirectUris().toArray(String[]::new),
                client.allowedGrantTypes().stream().map(GrantType::wireValue).toArray(String[]::new),
                client.allowedScopes().toArray(String[]::new),
                client.tokenEndpointAuthMethod().wireValue(), client.createdAt(), client.updatedAt());
    }

    @Override
    public void deleteByClientId(String clientId) {
        jpaRepository.deleteByClientId(clientId);
    }

    private static Client toDomain(ClientEntity entity) {
        Set<GrantType> grantTypes = Arrays.stream(entity.getAllowedGrantTypes())
                .map(GrantType::fromWireValue).collect(Collectors.toSet());
        return new Client(entity.getClientId(), entity.getClientSecretHash(), entity.getName(), entity.isConfidential(),
                Set.copyOf(Arrays.asList(entity.getRedirectUris())), grantTypes,
                Set.copyOf(Arrays.asList(entity.getAllowedScopes())),
                TokenEndpointAuthMethod.fromWireValue(entity.getTokenEndpointAuthMethod()),
                entity.getCreatedAt(), entity.getUpdatedAt());
    }
}
