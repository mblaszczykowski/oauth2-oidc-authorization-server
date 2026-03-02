package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

@Component
public class UserRepositoryAdapter implements UserRepository {

    private final UserJpaRepository jpaRepository;

    public UserRepositoryAdapter(UserJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public Optional<User> findById(UUID id) {
        return jpaRepository.findById(id).map(UserRepositoryAdapter::toDomain);
    }

    @Override
    public Optional<User> findByUsername(String username) {
        return jpaRepository.findByUsername(username).map(UserRepositoryAdapter::toDomain);
    }

    @Override
    public User save(User user) {
        UserEntity entity = new UserEntity(user.id(), user.username(), user.email(),
                user.passwordHash(), user.emailVerified(), user.createdAt());
        return toDomain(jpaRepository.save(entity));
    }

    private static User toDomain(UserEntity entity) {
        return new User(entity.getId(), entity.getUsername(), entity.getEmail(),
                entity.getPasswordHash(), entity.isEmailVerified(), entity.getCreatedAt());
    }
}
