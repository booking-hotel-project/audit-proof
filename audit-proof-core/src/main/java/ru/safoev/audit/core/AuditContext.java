package ru.safoev.audit.core;

/**
 * Request metadata attached to an audit event.
 *
 * <p>All values are optional and may be {@code null} when the event
 * is produced outside an HTTP request.
 */
public record AuditContext(
        String requestId,
        String ipAddress,
        String userAgent
) {

    public static AuditContext empty() {
        return new AuditContext(null, null, null);
    }
}
