package ru.safoev.audit.jpa;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AuditEventJpaRepository
        extends JpaRepository<AuditEventEntity, UUID>, JpaSpecificationExecutor<AuditEventEntity> {

    List<AuditEventEntity> findByChainIdOrderBySequenceAsc(String chainId);

    Optional<AuditEventEntity> findByChainIdAndSequence(String chainId, long sequence);

    @Modifying
    @Query("delete from AuditEventEntity e where e.chainId = :chainId and e.sequence <= :sequence")
    int deleteThroughSequence(
            @Param("chainId") String chainId,
            @Param("sequence") long sequence
    );
}
