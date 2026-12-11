package ru.safoev.audit.demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import ru.safoev.audit.core.AuditArchive;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;

import java.util.List;

/**
 * Demo archive that logs the segment. Production implementations should write
 * to WORM storage and be idempotent.
 */
@Component
public class DemoAuditArchive implements AuditArchive {

    private static final Logger log = LoggerFactory.getLogger(DemoAuditArchive.class);

    @Override
    public void archive(String chainId, List<AuditEvent> events, AuditCheckpoint checkpoint) {
        log.info("Archived {} events for chain '{}' through sequence {} (checkpoint {})",
                events.size(), chainId, checkpoint.sequence(), checkpoint.id());
    }
}
