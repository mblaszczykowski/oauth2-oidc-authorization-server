package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Role;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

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
    UserEntity entity =
        new UserEntity(
            user.id(),
            user.username(),
            user.email(),
            user.passwordHash(),
            user.emailVerified(),
            user.createdAt(),
            user.roles().stream().map(Role::name).toArray(String[]::new));
    return toDomain(jpaRepository.save(entity));
  }

  private static User toDomain(UserEntity entity) {
    return new User(
        entity.getId(),
        entity.getUsername(),
        entity.getEmail(),
        entity.getPasswordHash(),
        entity.isEmailVerified(),
        entity.getCreatedAt(),
        toRoles(entity.getRoles()));
  }

  private static Set<Role> toRoles(String[] roles) {
    if (roles == null) {
      return Set.of();
    }
    return Arrays.stream(roles)
        .map(UserRepositoryAdapter::parseRole)
        .filter(java.util.Objects::nonNull)
        .collect(Collectors.toUnmodifiableSet());
  }

  private static Role parseRole(String name) {
    try {
      return Role.valueOf(name);
    } catch (IllegalArgumentException e) {
      return null;
    }
  }
}
