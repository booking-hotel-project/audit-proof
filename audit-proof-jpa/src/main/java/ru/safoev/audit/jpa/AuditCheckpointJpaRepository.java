package ru.safoev.audit.jpa;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AuditCheckpointJpaRepository extends JpaRepository<AuditCheckpointEntity, UUID> {

    List<AuditCheckpointEntity> findByChainIdOrderBySequenceAscCreatedAtAsc(String chainId);
}
