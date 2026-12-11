package ru.safoev.audit.jpa;

import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.PageResult;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * JPA-backed read model for the web API and application queries.
 */
public class JpaAuditQueryService implements AuditQueryService {

    private final AuditEventJpaRepository eventRepository;
    private final AuditCheckpointJpaRepository checkpointRepository;
    private final AuditEventMapper mapper;

    public JpaAuditQueryService(
            AuditEventJpaRepository eventRepository,
            AuditCheckpointJpaRepository checkpointRepository,
            AuditEventMapper mapper
    ) {
        this.eventRepository = Objects.requireNonNull(eventRepository, "eventRepository must not be null");
        this.checkpointRepository = Objects.requireNonNull(
                checkpointRepository,
                "checkpointRepository must not be null"
        );
        this.mapper = Objects.requireNonNull(mapper, "mapper must not be null");
    }

    @Override
    public PageResult<AuditEvent> find(AuditEventFilter filter) {
        Objects.requireNonNull(filter, "filter must not be null");

        Specification<AuditEventEntity> specification = (root, query, criteriaBuilder) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(criteriaBuilder.equal(root.get("chainId"), filter.chainId()));
            if (filter.eventType() != null) {
                predicates.add(criteriaBuilder.equal(root.get("eventType"), filter.eventType()));
            }
            if (filter.actorId() != null) {
                predicates.add(criteriaBuilder.equal(root.get("actorId"), filter.actorId()));
            }
            if (filter.targetId() != null) {
                predicates.add(criteriaBuilder.equal(root.get("targetId"), filter.targetId()));
            }
            if (filter.from() != null) {
                predicates.add(criteriaBuilder.greaterThanOrEqualTo(
                        root.<OffsetDateTime>get("occurredAt"),
                        filter.from().atOffset(ZoneOffset.UTC)
                ));
            }
            if (filter.to() != null) {
                predicates.add(criteriaBuilder.lessThanOrEqualTo(
                        root.<OffsetDateTime>get("occurredAt"),
                        filter.to().atOffset(ZoneOffset.UTC)
                ));
            }
            return criteriaBuilder.and(predicates.toArray(Predicate[]::new));
        };

        Pageable pageable = PageRequest.of(
                filter.page(),
                filter.size(),
                Sort.by(Sort.Direction.DESC, "sequence")
        );
        Page<AuditEventEntity> page = eventRepository.findAll(specification, pageable);

        List<AuditEvent> items = page.getContent().stream()
                .map(mapper::toDomain)
                .toList();
        return new PageResult<>(items, page.getNumber(), page.getSize(), page.getTotalElements());
    }

    @Override
    public List<AuditCheckpoint> findCheckpoints(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        return checkpointRepository.findByChainIdOrderBySequenceAscCreatedAtAsc(chainId)
                .stream()
                .map(mapper::toDomain)
                .toList();
    }
}
