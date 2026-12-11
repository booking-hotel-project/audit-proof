package ru.safoev.audit.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import ru.safoev.audit.core.ChainState;

/**
 * Current head and retention floor of a persisted audit chain.
 *
 * <p>Rows are locked with {@code SELECT ... FOR UPDATE} while appending.
 * The version column is a second line of defence against lost updates.
 */
@Entity
@Table(name = "audit_chains")
public class AuditChainEntity {

    @Id
    @Column(name = "chain_id", nullable = false, length = 64)
    private String chainId;

    @Column(name = "last_sequence", nullable = false)
    private long lastSequence;

    @Column(name = "last_hash", nullable = false, length = 64)
    private String lastHash;

    @Column(name = "first_sequence", nullable = false)
    private long firstSequence;

    @Column(name = "first_hash", nullable = false, length = 64)
    private String firstHash;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected AuditChainEntity() {
    }

    public AuditChainEntity(String chainId, long lastSequence, String lastHash) {
        this(chainId, lastSequence, lastHash, 0, ChainState.GENESIS_HASH);
    }

    public AuditChainEntity(
            String chainId,
            long lastSequence,
            String lastHash,
            long firstSequence,
            String firstHash
    ) {
        this.chainId = chainId;
        this.lastSequence = lastSequence;
        this.lastHash = lastHash;
        this.firstSequence = firstSequence;
        this.firstHash = firstHash;
    }

    public String getChainId() {
        return chainId;
    }

    public long getLastSequence() {
        return lastSequence;
    }

    public String getLastHash() {
        return lastHash;
    }

    public long getFirstSequence() {
        return firstSequence;
    }

    public String getFirstHash() {
        return firstHash;
    }

    public long getVersion() {
        return version;
    }

    /**
     * Advances the chain head. The caller must hold the row lock.
     *
     * @param sequence new last sequence
     * @param hash     new last hash
     */
    public void advance(long sequence, String hash) {
        this.lastSequence = sequence;
        this.lastHash = hash;
    }

    /**
     * Advances the retention floor. The caller must hold the row lock.
     *
     * @param sequence new first archived sequence
     * @param hash     hash of the last archived event
     */
    public void retainThrough(long sequence, String hash) {
        if (sequence < firstSequence) {
            throw new IllegalArgumentException("retention floor cannot move backwards");
        }
        this.firstSequence = sequence;
        this.firstHash = hash;
    }
}
