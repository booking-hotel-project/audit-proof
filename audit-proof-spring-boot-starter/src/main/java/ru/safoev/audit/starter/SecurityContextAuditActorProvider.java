package ru.safoev.audit.starter;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import ru.safoev.audit.aop.AuditActorProvider;

import java.util.Optional;
import java.util.UUID;

/**
 * Resolves the actor from the Spring Security context.
 *
 * <p>The authentication name must be a UUID for automatic resolution. If the
 * application uses numeric or string user ids, provide a custom
 * {@link AuditActorProvider} bean.
 */
public final class SecurityContextAuditActorProvider implements AuditActorProvider {

    @Override
    public Optional<UUID> currentActorId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return Optional.empty();
        }

        Object principal = authentication.getPrincipal();
        if (principal instanceof UUID uuid) {
            return Optional.of(uuid);
        }

        return toUuid(authentication.getName());
    }

    private static Optional<UUID> toUuid(String value) {
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(UUID.fromString(value));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
