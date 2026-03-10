package com.oauthserver.admin.keys;

import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Feeds the key rotation visualizer in the console: an ACTIVE -> RETIRING -> RETIRED timeline.
 * <p>
 * The backend has supported zero-downtime rotation from the start, but the only way to see it
 * was to look directly at the `signing_keys` table — and this is the most interesting mechanic
 * in the whole project.
 */
@RestController
public class AdminSigningKeysController {

    private final SigningKeyRepository signingKeyRepository;

    public AdminSigningKeysController(SigningKeyRepository signingKeyRepository) {
        this.signingKeyRepository = signingKeyRepository;
    }

    @GetMapping("/admin/signing-keys")
    public List<SigningKeyView> list() {
        // findAllValidForVerification returns ACTIVE + RETIRING — i.e. exactly what's in the
        // JWKS. RETIRED keys deliberately aren't returned: a key disappearing from this list
        // IS what the visualizer is meant to show.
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

    /** {@code activeCount} != 1 means something is wrong — a partial unique index in the V2
     *  migration enforces this invariant, so in practice it should always be 1. */
    public record KeyRotationSummary(long activeCount, long retiringCount, int inJwks) {
    }
}
