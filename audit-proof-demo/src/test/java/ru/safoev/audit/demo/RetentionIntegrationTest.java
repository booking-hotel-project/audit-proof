package ru.safoev.audit.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditRetentionService;
import ru.safoev.audit.core.AuditTrail;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.RetentionResult;
import ru.safoev.audit.core.VerificationResult;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = {
        "audit-proof.chain-id=retention-test",
        "spring.datasource.url=jdbc:h2:mem:demo-retention-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1"
})
class RetentionIntegrationTest {

    @Autowired
    private AuditTrail auditTrail;

    @Autowired
    private CheckpointService checkpointService;

    @Autowired
    private AuditRetentionService retentionService;

    @Autowired
    private AuditVerifier verifier;

    @Autowired
    private AuditQueryService queryService;

    @Test
    void prunesThroughCheckpointAndKeepsChainVerifiable() {
        AuditEvent first = auditTrail.success("RETENTION_ONE", null, null, Map.of());
        checkpointService.createCheckpoint("retention-test");
        auditTrail.success("RETENTION_TWO", null, null, Map.of());

        RetentionResult result = retentionService.prune("retention-test", first.sequence());

        assertThat(result.archivedEvents()).isEqualTo(1);
        assertThat(result.firstSequence()).isEqualTo(1);

        VerificationResult verification = verifier.verify("retention-test");
        assertThat(verification.valid()).isTrue();
        assertThat(verification.checkedEvents()).isEqualTo(1);

        assertThat(queryService.find(new AuditEventFilter(
                "retention-test", null, null, null, null, null, 0, 10
        )).items()).extracting(AuditEvent::eventType).containsExactly("RETENTION_TWO");
    }
}
