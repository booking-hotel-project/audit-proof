package ru.safoev.audit.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.OffsetDateTime;
import java.util.UUID;

/**
 * Persisted checkpoint. The private key is never stored here.
 */
@Entity
@Table(
        name = "audit_checkpoints",
        indexes = {
                @Index(name = "idx_audit_checkpoints_chain_sequence", columnList = "chain_id, sequence_no"),
                @Index(name = "idx_audit_checkpoints_created", columnList = "created_at")
        }
)
public class AuditCheckpointEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "chain_id", nullable = false, length = 64, updatable = false)
    private String chainId;

    @Column(name = "sequence_no", nullable = false, updatable = false)
    private long sequence;

    @Column(name = "last_hash", nullable = false, length = 64, updatable = false)
    private String lastHash;

    @Column(name = "signature", nullable = false, length = 1024, updatable = false)
    private String signature;

    @Column(name = "key_id", nullable = false, length = 64, updatable = false)
    private String keyId;

    @Column(name = "algorithm", nullable = false, length = 32, updatable = false)
    private String algorithm;

    @Column(name = "payload_version", nullable = false, updatable = false)
    private int payloadVersion;

    @Column(name = "created_at", nullable = false, updatable = false)
    private OffsetDateTime createdAt;

    protected AuditCheckpointEntity() {
    }

    public AuditCheckpointEntity(
            UUID id,
            String chainId,
            long sequence,
            String lastHash,
            String signature,
            String keyId,
            OffsetDateTime createdAt
    ) {
        this(id, chainId, sequence, lastHash, signature, keyId, createdAt, "Ed25519", 1);
    }

    public AuditCheckpointEntity(
            UUID id,
            String chainId,
            long sequence,
            String lastHash,
            String signature,
            String keyId,
            OffsetDateTime createdAt,
            String algorithm,
            int payloadVersion
    ) {
        this.id = id;
        this.chainId = chainId;
        this.sequence = sequence;
        this.lastHash = lastHash;
        this.signature = signature;
        this.keyId = keyId;
        this.algorithm = algorithm;
        this.payloadVersion = payloadVersion;
        this.createdAt = createdAt;
    }

    public UUID getId() {
        return id;
    }

    public String getChainId() {
        return chainId;
    }

    public long getSequence() {
        return sequence;
    }

    public String getLastHash() {
        return lastHash;
    }

    public String getSignature() {
        return signature;
    }

    public String getKeyId() {
        return keyId;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public int getPayloadVersion() {
        return payloadVersion;
    }

    public OffsetDateTime getCreatedAt() {
        return createdAt;
    }
}
