package ru.safoev.audit.web;

import ru.safoev.audit.core.VerificationResult;

/**
 * Public verification report.
 */
public record AuditVerificationResponse(
        boolean valid,
        String chainId,
        long checkedEvents,
        long checkedCheckpoints,
        Long firstBrokenSequence,
        String reason
) {

    public static AuditVerificationResponse from(VerificationResult result) {
        return new AuditVerificationResponse(
                result.valid(),
                result.chainId(),
                result.checkedEvents(),
                result.checkedCheckpoints(),
                result.firstBrokenSequence(),
                result.reason() == null ? null : result.reason().name()
        );
    }
}
