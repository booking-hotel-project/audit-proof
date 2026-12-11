package ru.safoev.audit.demo;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditTrail;
import ru.safoev.audit.core.AuditVerifier;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:demo-app-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
class DemoApplicationTest {

    @Autowired
    private AuditTrail auditTrail;

    @Autowired
    private AuditVerifier verifier;

    @Autowired
    private CheckpointService checkpointService;

    @Test
    void writesAndVerifiesAnEvent() {
        AuditEvent event = auditTrail.success(
                "DEMO_EVENT",
                null,
                null,
                Map.of("source", "test")
        );

        checkpointService.createCheckpoint("demo");

        assertThat(event.sequence()).isPositive();
        assertThat(event.hash()).hasSize(64);
        assertThat(verifier.verify("demo").valid()).isTrue();
    }
}
