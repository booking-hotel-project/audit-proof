package ru.safoev.audit.core;

/**
 * Current head of an audit chain.
 *
 * <p>Stored separately from events so it can be locked with
 * {@code SELECT ... FOR UPDATE} while appending.
 */
public record ChainState(
        String chainId,
        long lastSequence,
        String lastHash
) {

    public static final String GENESIS_HASH = "0".repeat(64);

    public ChainState {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (lastSequence < 0) {
            throw new IllegalArgumentException("lastSequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(lastHash)) {
            throw new IllegalArgumentException("lastHash must be a 64-char SHA-256 hex string");
        }
    }

    public static ChainState genesis(String chainId) {
        return new ChainState(chainId, 0, GENESIS_HASH);
    }
}
