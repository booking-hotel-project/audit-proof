package ru.safoev.audit.core;

/**
 * Retention floor of a chain.
 *
 * <p>Events with a sequence less than or equal to {@code firstSequence} have
 * been archived and removed. Verification continues at
 * {@code firstSequence + 1}, using {@code firstHash} as the previous hash.
 */
public record RetentionState(
        String chainId,
        long firstSequence,
        String firstHash
) {

    public RetentionState {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (firstSequence < 0) {
            throw new IllegalArgumentException("firstSequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(firstHash)) {
            throw new IllegalArgumentException("firstHash must be a 64-char SHA-256 hex string");
        }
    }

    public static RetentionState genesis(String chainId) {
        return new RetentionState(chainId, 0, ChainState.GENESIS_HASH);
    }
}
