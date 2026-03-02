package com.oauthserver.core.port;

import com.oauthserver.core.model.User;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository {
    Optional<User> findById(UUID id);

    Optional<User> findByUsername(String username);

    User save(User user);
}
