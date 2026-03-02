package com.oauthserver.core.port;

import com.oauthserver.core.model.Client;

import java.util.List;
import java.util.Optional;

public interface ClientRepository {
    Optional<Client> findByClientId(String clientId);

    List<Client> findAll();

    Client save(Client client);

    void deleteByClientId(String clientId);
}
