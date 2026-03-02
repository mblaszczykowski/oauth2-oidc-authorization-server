package com.oauthserver.core.port;

import com.oauthserver.core.model.Consent;

import java.util.Optional;
import java.util.UUID;

public interface ConsentRepository {
    Consent save(Consent consent);

    Optional<Consent> findByUserAndClient(UUID userId, String clientId);
}
