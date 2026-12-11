package ru.safoev.audit.demo;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditRetentionService;
import ru.safoev.audit.core.AuditTrail;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.PageResult;
import ru.safoev.audit.core.RetentionResult;
import ru.safoev.audit.core.VerificationResult;
import ru.safoev.audit.starter.AuditProofProperties;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/demo")
public class DemoController {

    private final AuditTrail auditTrail;
    private final AuditQueryService queryService;
    private final CheckpointService checkpointService;
    private final AuditVerifier verifier;
    private final AuditRetentionService retentionService;
    private final AuditProofProperties properties;

    public DemoController(
            AuditTrail auditTrail,
            AuditQueryService queryService,
            CheckpointService checkpointService,
            AuditVerifier verifier,
            AuditRetentionService retentionService,
            AuditProofProperties properties
    ) {
        this.auditTrail = auditTrail;
        this.queryService = queryService;
        this.checkpointService = checkpointService;
        this.verifier = verifier;
        this.retentionService = retentionService;
        this.properties = properties;
    }

    @PostMapping("/events")
    public AuditEvent append(@RequestBody(required = false) DemoEventRequest request) {
        DemoEventRequest event = request == null
                ? new DemoEventRequest("DEMO_EVENT", true, null, null, null, Map.of())
                : request;
        Map<String, String> details = event.details() == null ? Map.of() : event.details();

        if (Boolean.FALSE.equals(event.success())) {
            String errorCode = event.errorCode() == null || event.errorCode().isBlank()
                    ? "DEMO_FAILURE"
                    : event.errorCode();
            return auditTrail.failure(
                    event.eventType() == null ? "DEMO_EVENT" : event.eventType(),
                    event.actorId(),
                    event.targetId(),
                    errorCode,
                    details
            );
        }
        return auditTrail.success(
                event.eventType() == null ? "DEMO_EVENT" : event.eventType(),
                event.actorId(),
                event.targetId(),
                details
        );
    }

    @GetMapping("/events")
    public PageResult<AuditEvent> events(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        return queryService.find(new AuditEventFilter(
                properties.getChainId(), null, null, null, null, null, page, size
        ));
    }

    @PostMapping("/checkpoints")
    public AuditCheckpoint checkpoint() {
        return checkpointService.createCheckpoint(properties.getChainId());
    }

    @PostMapping("/retention")
    public RetentionResult retention(@RequestParam long throughSequence) {
        return retentionService.prune(properties.getChainId(), throughSequence);
    }

    @GetMapping("/verify")
    public VerificationResult verify() {
        return verifier.verify(properties.getChainId());
    }

    public record DemoEventRequest(
            String eventType,
            Boolean success,
            String errorCode,
            UUID actorId,
            UUID targetId,
            Map<String, String> details
    ) {
    }
}
