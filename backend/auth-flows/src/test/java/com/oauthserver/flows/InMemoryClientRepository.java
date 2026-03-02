package com.oauthserver.flows;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class InMemoryClientRepository implements ClientRepository {

    private final Map<String, Client> clients = new LinkedHashMap<>();

    void add(Client client) {
        clients.put(client.clientId(), client);
    }

    @Override
    public Optional<Client> findByClientId(String clientId) {
        return Optional.ofNullable(clients.get(clientId));
    }

    @Override
    public List<Client> findAll() {
        return List.copyOf(clients.values());
    }

    @Override
    public Client save(Client client) {
        clients.put(client.clientId(), client);
        return client;
    }

    @Override
    public void deleteByClientId(String clientId) {
        clients.remove(clientId);
    }
}
