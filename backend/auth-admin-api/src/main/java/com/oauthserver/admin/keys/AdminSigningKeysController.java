package com.oauthserver.admin.keys;

import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Zasila wizualizator rotacji kluczy w konsoli: oś czasu ACTIVE -> RETIRING -> RETIRED.
 * <p>
 * Backend wspierał rotację bez przestoju od początku, ale jedynym sposobem, żeby ją zobaczyć,
 * było zaglądanie do tabeli `signing_keys` — a to najciekawsza mechanika w całym projekcie.
 */
@RestController
public class AdminSigningKeysController {

    private final SigningKeyRepository signingKeyRepository;

    public AdminSigningKeysController(SigningKeyRepository signingKeyRepository) {
        this.signingKeyRepository = signingKeyRepository;
    }

    @GetMapping("/admin/signing-keys")
    public List<SigningKeyView> list() {
        // findAllValidForVerification zwraca ACTIVE + RETIRING — czyli dokładnie to, co jest
        // w JWKS. RETIRED celowo nie wracają: zniknięcie klucza z tej listy JEST tym, co
        // wizualizator ma pokazać.
        return signingKeyRepository.findAllValidForVerification().stream()
                .sorted((a, b) -> b.activeFrom().compareTo(a.activeFrom()))
                .map(SigningKeyView::from)
                .toList();
    }

    @GetMapping("/admin/signing-keys/summary")
    public KeyRotationSummary summary() {
        List<SigningKeyView> keys = list();
        return new KeyRotationSummary(
                keys.stream().filter(k -> SigningKeyStatus.ACTIVE.name().equals(k.status())).count(),
                keys.stream().filter(k -> SigningKeyStatus.RETIRING.name().equals(k.status())).count(),
                keys.size());
    }

    /** {@code activeCount} != 1 oznacza, że coś jest nie tak — niezmiennik wymusza częściowy
     *  indeks unikalny w migracji V2, więc w praktyce zawsze powinno być 1. */
    public record KeyRotationSummary(long activeCount, long retiringCount, int inJwks) {
    }
}
