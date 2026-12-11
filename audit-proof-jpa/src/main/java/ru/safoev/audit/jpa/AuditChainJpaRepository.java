package ru.safoev.audit.jpa;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface AuditChainJpaRepository extends JpaRepository<AuditChainEntity, String> {

    /**
     * Locks the chain row for the duration of the surrounding transaction.
     * This is the serialization point for appends.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from AuditChainEntity c where c.chainId = :chainId")
    Optional<AuditChainEntity> findForUpdate(@Param("chainId") String chainId);
}
