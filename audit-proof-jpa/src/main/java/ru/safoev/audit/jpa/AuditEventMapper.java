package ru.safoev.audit.jpa;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;

import java.time.ZoneOffset;
import java.util.Map;
import java.util.Objects;

/**
 * Maps between immutable core records and JPA entities.
 */
public final class AuditEventMapper {

    private static final TypeReference<Map<String, String>> DETAILS_TYPE = new TypeReference<>() {
    };

    private final ObjectMapper objectMapper;

    public AuditEventMapper(ObjectMapper objectMapper) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
    }

    public AuditEventEntity toEntity(AuditEvent event) {
        return new AuditEventEntity(
                event.id(),
                event.chainId(),
                event.sequence(),
                event.eventType(),
                event.outcome(),
                event.actorId(),
                event.targetId(),
                event.requestId(),
                event.ipAddress(),
                event.userAgent(),
                event.errorCode(),
                toJson(event.details()),
                event.prevHash(),
                event.hash(),
                event.occurredAt().atOffset(ZoneOffset.UTC)
        );
    }

    public AuditEvent toDomain(AuditEventEntity entity) {
        return new AuditEvent(
                entity.getId(),
                entity.getChainId(),
                entity.getSequence(),
                entity.getEventType(),
                entity.getOutcome(),
                entity.getActorId(),
                entity.getTargetId(),
                entity.getRequestId(),
                entity.getIpAddress(),
                entity.getUserAgent(),
                entity.getErrorCode(),
                fromJson(entity.getDetailsJson()),
                entity.getPrevHash(),
                entity.getHash(),
                entity.getOccurredAt().toInstant()
        );
    }

    public AuditCheckpointEntity toEntity(AuditCheckpoint checkpoint) {
        return new AuditCheckpointEntity(
                checkpoint.id(),
                checkpoint.chainId(),
                checkpoint.sequence(),
                checkpoint.lastHash(),
                checkpoint.signature(),
                checkpoint.keyId(),
                checkpoint.createdAt().atOffset(ZoneOffset.UTC),
                checkpoint.algorithm(),
                checkpoint.payloadVersion()
        );
    }

    public AuditCheckpoint toDomain(AuditCheckpointEntity entity) {
        return new AuditCheckpoint(
                entity.getId(),
                entity.getChainId(),
                entity.getSequence(),
                entity.getLastHash(),
                entity.getSignature(),
                entity.getKeyId(),
                entity.getCreatedAt().toInstant(),
                entity.getAlgorithm(),
                entity.getPayloadVersion()
        );
    }

    private String toJson(Map<String, String> details) {
        try {
            return objectMapper.writeValueAsString(details == null ? Map.of() : details);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize audit details", e);
        }
    }

    private Map<String, String> fromJson(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, String> details = objectMapper.readValue(json, DETAILS_TYPE);
            return details == null ? Map.of() : Map.copyOf(details);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to deserialize audit details", e);
        }
    }
}
