package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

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

  @Override
  public Client save(Client client) {
    UUID existingId =
        jpaRepository.findByClientId(client.clientId()).map(ClientEntity::getId).orElse(null);
    if (existingId != null) {
      return toDomain(jpaRepository.save(entity(existingId, client)));
    }
    try {
      return toDomain(jpaRepository.save(entity(null, client)));
    } catch (DataIntegrityViolationException raceLost) {
      UUID winnerId =
          jpaRepository
              .findByClientId(client.clientId())
              .map(ClientEntity::getId)
              .orElseThrow(() -> raceLost);
      return toDomain(jpaRepository.save(entity(winnerId, client)));
    }
  }

  private static ClientEntity entity(UUID id, Client client) {
    return new ClientEntity(
        id,
        client.clientId(),
        client.clientSecretHash(),
        client.name(),
        client.confidential(),
        client.redirectUris().toArray(String[]::new),
        client.allowedGrantTypes().stream().map(GrantType::wireValue).toArray(String[]::new),
        client.allowedScopes().toArray(String[]::new),
        client.tokenEndpointAuthMethod().wireValue(),
        client.createdAt(),
        client.updatedAt());
  }

  @Override
  public void deleteByClientId(String clientId) {
    jpaRepository.deleteByClientId(clientId);
  }

  private static Client toDomain(ClientEntity entity) {
    Set<GrantType> grantTypes =
        Arrays.stream(entity.getAllowedGrantTypes())
            .map(GrantType::fromWireValue)
            .collect(Collectors.toSet());
    return new Client(
        entity.getClientId(),
        entity.getClientSecretHash(),
        entity.getName(),
        entity.isConfidential(),
        Set.copyOf(Arrays.asList(entity.getRedirectUris())),
        grantTypes,
        Set.copyOf(Arrays.asList(entity.getAllowedScopes())),
        TokenEndpointAuthMethod.fromWireValue(entity.getTokenEndpointAuthMethod()),
        entity.getCreatedAt(),
        entity.getUpdatedAt());
  }
}
