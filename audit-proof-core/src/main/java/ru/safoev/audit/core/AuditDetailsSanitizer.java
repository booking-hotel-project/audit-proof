package ru.safoev.audit.core;

import java.util.Map;

/**
 * Sanitizes event details before they enter the hash chain.
 *
 * <p>Use it to mask or remove PII. Returning {@code null} is treated as an
 * empty map.
 */
@FunctionalInterface
public interface AuditDetailsSanitizer {

    Map<String, String> sanitize(Map<String, String> details);

    static AuditDetailsSanitizer identity() {
        return details -> details;
    }
}
