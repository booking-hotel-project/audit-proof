package ru.safoev.audit.aop;

import java.util.Optional;
import java.util.UUID;

/**
 * Resolves the current actor id for annotation-based audit events.
 */
@FunctionalInterface
public interface AuditActorProvider {

    /**
     * @return current actor id, or empty when the request is anonymous
     */
    Optional<UUID> currentActorId();

    /**
     * Provider for applications without an authenticated actor.
     */
    static AuditActorProvider empty() {
        return Optional::empty;
    }
}
