package ru.safoev.audit.core;

import java.util.List;

/**
 * Read-side SPI for audit queries.
 */
public interface AuditQueryService {

    PageResult<AuditEvent> find(AuditEventFilter filter);

    List<AuditCheckpoint> findCheckpoints(String chainId);
}
