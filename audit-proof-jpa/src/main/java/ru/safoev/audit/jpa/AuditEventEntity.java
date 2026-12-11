package ru.safoev.audit.jpa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import ru.safoev.audit.core.AuditOutcome;

import java.time.OffsetDateTime;
import java.util.UUID;

/**
 * Persisted audit event. The hash fields are stored exactly as they were
 * computed by the core module; persistence must never rewrite them.
 */
@Entity
@Table(
        name = "audit_events",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_audit_events_chain_sequence",
                columnNames = {"chain_id", "sequence_no"}
        ),
        indexes = {
                @Index(name = "idx_audit_events_chain_occurred", columnList = "chain_id, occurred_at"),
                @Index(name = "idx_audit_events_actor", columnList = "actor_id"),
                @Index(name = "idx_audit_events_target", columnList = "target_id")
        }
)
public class AuditEventEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "chain_id", nullable = false, length = 64, updatable = false)
    private String chainId;

    @Column(name = "sequence_no", nullable = false, updatable = false)
    private long sequence;

    @Column(name = "event_type", nullable = false, length = 64, updatable = false)
    private String eventType;

    @Enumerated(EnumType.STRING)
    @Column(name = "outcome", nullable = false, length = 16, updatable = false)
    private AuditOutcome outcome;

    @Column(name = "actor_id", updatable = false)
    private UUID actorId;

    @Column(name = "target_id", updatable = false)
    private UUID targetId;

    @Column(name = "request_id", length = 64, updatable = false)
    private String requestId;

    @Column(name = "ip_address", length = 45, updatable = false)
    private String ipAddress;

    @Column(name = "user_agent", length = 512, updatable = false)
    private String userAgent;

    @Column(name = "error_code", length = 64, updatable = false)
    private String errorCode;

    @Column(name = "details_json", nullable = false, length = 65535, updatable = false)
    private String detailsJson;

    @Column(name = "prev_hash", nullable = false, length = 64, updatable = false)
    private String prevHash;

    @Column(name = "hash", nullable = false, length = 64, updatable = false)
    private String hash;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private OffsetDateTime occurredAt;

    protected AuditEventEntity() {
    }

    public AuditEventEntity(
            UUID id,
            String chainId,
            long sequence,
            String eventType,
            AuditOutcome outcome,
            UUID actorId,
            UUID targetId,
            String requestId,
            String ipAddress,
            String userAgent,
            String errorCode,
            String detailsJson,
            String prevHash,
            String hash,
            OffsetDateTime occurredAt
    ) {
        this.id = id;
        this.chainId = chainId;
        this.sequence = sequence;
        this.eventType = eventType;
        this.outcome = outcome;
        this.actorId = actorId;
        this.targetId = targetId;
        this.requestId = requestId;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.errorCode = errorCode;
        this.detailsJson = detailsJson;
        this.prevHash = prevHash;
        this.hash = hash;
        this.occurredAt = occurredAt;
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

    public String getEventType() {
        return eventType;
    }

    public AuditOutcome getOutcome() {
        return outcome;
    }

    public UUID getActorId() {
        return actorId;
    }

    public UUID getTargetId() {
        return targetId;
    }

    public String getRequestId() {
        return requestId;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getDetailsJson() {
        return detailsJson;
    }

    public String getPrevHash() {
        return prevHash;
    }

    public String getHash() {
        return hash;
    }

    public OffsetDateTime getOccurredAt() {
        return occurredAt;
    }
}
