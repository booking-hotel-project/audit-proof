package ru.safoev.audit.web;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.PageResult;
import ru.safoev.audit.core.VerificationResult;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Read-only audit API.
 *
 * <p>This controller exposes query, verification and checkpoint data. It does
 * not implement authentication or authorization; protect it with Spring
 * Security or an API gateway in production.
 */
@RestController
@RequestMapping("/audit")
public class AuditController {

    private final AuditQueryService queryService;
    private final AuditVerifier verifier;
    private final String defaultChainId;

    public AuditController(AuditQueryService queryService, AuditVerifier verifier) {
        this(queryService, verifier, "default");
    }

    public AuditController(
            AuditQueryService queryService,
            AuditVerifier verifier,
            String defaultChainId
    ) {
        this.queryService = Objects.requireNonNull(queryService, "queryService must not be null");
        this.verifier = Objects.requireNonNull(verifier, "verifier must not be null");
        if (defaultChainId == null || defaultChainId.isBlank()) {
            throw new IllegalArgumentException("defaultChainId must not be blank");
        }
        this.defaultChainId = defaultChainId.trim();
    }

    @GetMapping("/events")
    public AuditPageResponse<AuditEventResponse> findEvents(
            @RequestParam(required = false) String chainId,
            @RequestParam(required = false) String eventType,
            @RequestParam(required = false) UUID actorId,
            @RequestParam(required = false) UUID targetId,
            @RequestParam(required = false)
            @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false)
            @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        AuditEventFilter filter = new AuditEventFilter(
                resolveChainId(chainId), eventType, actorId, targetId, from, to, page, size
        );
        PageResult<AuditEvent> result = queryService.find(filter);
        List<AuditEventResponse> items = result.items().stream()
                .map(AuditEventResponse::from)
                .toList();
        return AuditPageResponse.from(new PageResult<>(
                items, result.page(), result.size(), result.total()
        ));
    }

    @GetMapping("/verify")
    public AuditVerificationResponse verify(
            @RequestParam(required = false) String chainId
    ) {
        VerificationResult result = verifier.verify(resolveChainId(chainId));
        return AuditVerificationResponse.from(result);
    }

    @GetMapping("/checkpoints")
    public List<AuditCheckpointResponse> checkpoints(
            @RequestParam(required = false) String chainId
    ) {
        List<AuditCheckpoint> checkpoints = queryService.findCheckpoints(resolveChainId(chainId));
        return checkpoints.stream()
                .map(AuditCheckpointResponse::from)
                .toList();
    }

    private String resolveChainId(String chainId) {
        return chainId == null || chainId.isBlank() ? defaultChainId : chainId.trim();
    }
}
