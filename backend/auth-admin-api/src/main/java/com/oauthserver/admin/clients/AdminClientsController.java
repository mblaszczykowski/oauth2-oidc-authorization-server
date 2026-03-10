package com.oauthserver.admin.clients;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Client CRUD. Access requires an access token with the {@code admin} scope whose subject
 * holds the ADMIN role ({@code AdminAccessFilter} in
 * auth-web) — proportionate to a demo instance. In production: an admin role with a full
 * permission model, see README.
 */
@RestController
@RequestMapping("/admin/clients")
public class AdminClientsController {

    private final ClientRepository clientRepository;
    private final SecretVerifier secretVerifier;
    private final Clock clock;

    public AdminClientsController(ClientRepository clientRepository, SecretVerifier secretVerifier, Clock clock) {
        this.clientRepository = clientRepository;
        this.secretVerifier = secretVerifier;
        this.clock = clock;
    }

    @GetMapping
    public List<ClientView> list() {
        return clientRepository.findAll().stream().map(ClientView::from).toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public CreatedClientResponse create(@Valid @RequestBody CreateClientRequest request) {
        // GrantType.fromWireValue (and the Client constructor) throw IllegalArgumentException
        // for invalid input — without this catch, a request with a typo in grant_type ended
        // up as a bare 500 instead of a readable 400 (found during audit).
        try {
            return doCreate(request);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
        }
    }

    private CreatedClientResponse doCreate(CreateClientRequest request) {
        // Without toLowerCase(): randomToken() is base64url, so case-folding threw away
        // entropy, and a collision would NOT fail loudly — ClientRepositoryAdapter.save
        // looks up the row by client_id and would silently OVERWRITE the existing client.
        String clientId = "client-" + Hashes.randomToken().substring(0, 16);
        String rawSecret = request.confidential() ? Hashes.randomToken() : null;
        String secretHash = rawSecret != null ? secretVerifier.encode(rawSecret) : null;

        Set<GrantType> grantTypes = request.grantTypes().stream().map(GrantType::fromWireValue).collect(Collectors.toSet());
        Instant now = clock.instant();

        Client client = new Client(clientId, secretHash, request.name(), request.confidential(),
                request.redirectUris(), grantTypes, request.scopes(),
                request.confidential() ? TokenEndpointAuthMethod.CLIENT_SECRET_BASIC : TokenEndpointAuthMethod.NONE,
                now, now);
        clientRepository.save(client);

        return new CreatedClientResponse(clientId, rawSecret);
    }

    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable String clientId) {
        if (clientRepository.findByClientId(clientId).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown client_id");
        }
        clientRepository.deleteByClientId(clientId);
    }
}
