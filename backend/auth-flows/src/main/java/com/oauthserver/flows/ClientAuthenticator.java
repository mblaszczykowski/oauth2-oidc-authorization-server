package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;
import java.util.Optional;

public final class ClientAuthenticator {

  private final ClientRepository clientRepository;
  private final SecretVerifier secretVerifier;

  private final String dummyClientSecretHash;

  public ClientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
    this.clientRepository = clientRepository;
    this.secretVerifier = secretVerifier;
    this.dummyClientSecretHash =
        secretVerifier.encode("dummy-secret-for-constant-time-client-auth");
  }

  private static final String GENERIC_AUTH_FAILURE = "Unknown client or invalid credentials";

  public Client authenticateConfidential(String clientId, String clientSecret) {
    return authenticateConfidential(clientId, clientSecret, null);
  }

  public Client authenticateConfidential(
      String clientId, String clientSecret, TokenEndpointAuthMethod method) {
    Client client = authenticate(clientId, clientSecret, method);
    if (!client.confidential()) {
      throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
    }
    return client;
  }

  public Client authenticate(String clientId, String clientSecret) {
    return authenticate(clientId, clientSecret, null);
  }

  public Client authenticate(String clientId, String clientSecret, TokenEndpointAuthMethod method) {
    if (clientId == null || clientId.isBlank()) {
      throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
    }
    Optional<Client> maybeClient = clientRepository.findByClientId(clientId);

    String hashToCheck = maybeClient.map(Client::clientSecretHash).orElse(dummyClientSecretHash);
    boolean secretMatches = secretVerifier.matches(clientSecret, hashToCheck);

    if (maybeClient.isEmpty()) {
      throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
    }
    Client client = maybeClient.get();
    if (method != null && method != client.tokenEndpointAuthMethod()) {
      throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
    }
    if (client.confidential() && !secretMatches) {
      throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
    }
    return client;
  }
}
