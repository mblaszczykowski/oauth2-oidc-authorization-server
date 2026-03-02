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
 * CRUD klientów (plan.md §5 "Admin API"). Świadomie bez uwierzytelnienia w tej wersji
 * (patrz README "Security considerations" / "What I'd do differently") — dopuszczalne
 * dla instancji demo, absolutnie nie do produkcji bez roli admina lub API key.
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
        // GrantType.fromWireValue (i konstruktor Client) rzucają IllegalArgumentException dla
        // niepoprawnych danych wejściowych — bez tego łapania request z literówką w grant_type
        // kończył się gołym 500 zamiast czytelnego 400 (znalezione przy audycie).
        try {
            return doCreate(request);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
        }
    }

    private CreatedClientResponse doCreate(CreateClientRequest request) {
        // Bez toLowerCase(): randomToken() jest base64url, więc składanie wielkości liter
        // wyrzucało entropię, a kolizja NIE kończyła się błędem — ClientRepositoryAdapter.save
        // odnajduje wiersz po client_id i po cichu NADPISAŁBY istniejącego klienta.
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
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Nieznany client_id");
        }
        clientRepository.deleteByClientId(clientId);
    }
}
