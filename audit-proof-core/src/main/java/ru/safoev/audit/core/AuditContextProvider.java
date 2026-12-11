package ru.safoev.audit.core;

/**
 * SPI for resolving the current request context.
 *
 * <p>Implementations may return {@link AuditContext#empty()} when no
 * request context is available.
 */
@FunctionalInterface
public interface AuditContextProvider {

    /**
     * @return current request context, never {@code null}
     */
    AuditContext current();

    static AuditContextProvider empty() {
        return AuditContext::empty;
    }
}
