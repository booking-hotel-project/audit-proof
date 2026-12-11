package ru.safoev.audit.core;

/**
 * Result of chain verification.
 *
 * <p>A valid result has no broken sequence and no reason. An invalid result
 * must contain both.
 */
public record VerificationResult(
        boolean valid,
        String chainId,
        long checkedEvents,
        long checkedCheckpoints,
        Long firstBrokenSequence,
        VerificationReason reason
) {

    public VerificationResult {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (checkedEvents < 0) {
            throw new IllegalArgumentException("checkedEvents must be >= 0");
        }
        if (checkedCheckpoints < 0) {
            throw new IllegalArgumentException("checkedCheckpoints must be >= 0");
        }
        if (valid && (firstBrokenSequence != null || reason != null)) {
            throw new IllegalArgumentException("valid result must not contain a broken sequence or reason");
        }
        if (!valid && (firstBrokenSequence == null || reason == null)) {
            throw new IllegalArgumentException("invalid result must contain a broken sequence and reason");
        }
    }

    public static VerificationResult valid(String chainId, long checkedEvents) {
        return valid(chainId, checkedEvents, 0);
    }

    public static VerificationResult valid(
            String chainId,
            long checkedEvents,
            long checkedCheckpoints
    ) {
        return new VerificationResult(true, chainId, checkedEvents, checkedCheckpoints, null, null);
    }

    public static VerificationResult invalid(
            String chainId,
            long checkedEvents,
            long firstBrokenSequence,
            VerificationReason reason
    ) {
        return invalid(chainId, checkedEvents, 0, firstBrokenSequence, reason);
    }

    public static VerificationResult invalid(
            String chainId,
            long checkedEvents,
            long checkedCheckpoints,
            long firstBrokenSequence,
            VerificationReason reason
    ) {
        return new VerificationResult(
                false,
                chainId,
                checkedEvents,
                checkedCheckpoints,
                firstBrokenSequence,
                reason
        );
    }
}
