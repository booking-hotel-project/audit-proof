package ru.safoev.audit.core;

import java.util.UUID;

/**
 * Generates identifiers for audit events.
 */
@FunctionalInterface
public interface IdGenerator {

    /**
     * @return unique event identifier
     */
    UUID nextId();

    static IdGenerator random() {
        return UUID::randomUUID;
    }
}
