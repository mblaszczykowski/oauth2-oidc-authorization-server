package com.oauthserver.admin.keys;

import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminSigningKeysController {

  private final SigningKeyRepository signingKeyRepository;

  public AdminSigningKeysController(SigningKeyRepository signingKeyRepository) {
    this.signingKeyRepository = signingKeyRepository;
  }

  @GetMapping("/admin/signing-keys")
  public List<SigningKeyView> list() {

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

  public record KeyRotationSummary(long activeCount, long retiringCount, int inJwks) {}
}
