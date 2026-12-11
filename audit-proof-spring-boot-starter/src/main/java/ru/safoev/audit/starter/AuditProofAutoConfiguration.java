package ru.safoev.audit.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import ru.safoev.audit.core.AuditContextProvider;
import ru.safoev.audit.core.AuditCheckpointAnchor;
import ru.safoev.audit.core.AuditArchive;
import ru.safoev.audit.core.AuditRetentionService;
import ru.safoev.audit.core.AuditDetailsSanitizer;
import ru.safoev.audit.core.AuditEventStore;
import ru.safoev.audit.core.AuditSigner;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditTrail;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.CheckpointService;
import ru.safoev.audit.core.CheckpointVerifier;
import ru.safoev.audit.core.DefaultAuditTrail;
import ru.safoev.audit.core.HashChain;
import ru.safoev.audit.core.IdGenerator;
import ru.safoev.audit.jpa.AuditEventJpaRepository;
import ru.safoev.audit.jpa.AuditEventMapper;
import ru.safoev.audit.jpa.AuditCheckpointJpaRepository;
import ru.safoev.audit.jpa.AuditChainJpaRepository;
import ru.safoev.audit.jpa.JpaAuditEventStore;
import ru.safoev.audit.jpa.JpaAuditQueryService;
import ru.safoev.audit.web.WebAuditContextProvider;

import java.time.Clock;

/**
 * Auto-configures the audit core, JPA store and default trail.
 */
@AutoConfiguration(before = JpaRepositoriesAutoConfiguration.class)
@AutoConfigurationPackage(basePackageClasses = AuditEventJpaRepository.class)
@ConditionalOnProperty(prefix = "audit-proof", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(AuditProofProperties.class)
public class AuditProofAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AuditProofAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    public AuditEventMapper auditEventMapper(ObjectProvider<ObjectMapper> objectMapper) {
        return new AuditEventMapper(objectMapper.getIfAvailable(ObjectMapper::new));
    }

    @Bean
    @ConditionalOnMissingBean(AuditEventStore.class)
    public JpaAuditEventStore auditEventStore(
            AuditEventJpaRepository eventRepository,
            AuditChainJpaRepository chainRepository,
            AuditCheckpointJpaRepository checkpointRepository,
            AuditEventMapper mapper
    ) {
        return new JpaAuditEventStore(eventRepository, chainRepository, checkpointRepository, mapper);
    }

    @Bean
    @ConditionalOnMissingBean(AuditQueryService.class)
    public JpaAuditQueryService auditQueryService(
            AuditEventJpaRepository eventRepository,
            AuditCheckpointJpaRepository checkpointRepository,
            AuditEventMapper mapper
    ) {
        return new JpaAuditQueryService(eventRepository, checkpointRepository, mapper);
    }

    @Bean
    @ConditionalOnMissingBean
    public HashChain auditHashChain() {
        return new HashChain();
    }

    @Bean
    @ConditionalOnMissingBean
    public Clock auditClock() {
        return Clock.systemUTC();
    }

    @Bean
    @ConditionalOnMissingBean
    public IdGenerator auditIdGenerator() {
        return IdGenerator.random();
    }

    @Bean
    @ConditionalOnMissingBean
    public AuditDetailsSanitizer auditDetailsSanitizer() {
        return AuditDetailsSanitizer.identity();
    }

    @Bean
    @ConditionalOnMissingBean(AuditContextProvider.class)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "jakarta.servlet.http.HttpServletRequest")
    public AuditContextProvider webAuditContextProvider(AuditProofProperties properties) {
        AuditProofProperties.Context context = properties.getContext();
        return new WebAuditContextProvider(
                context != null && context.isTrustForwardedHeaders()
        );
    }

    @Bean
    @ConditionalOnMissingBean(AuditTrail.class)
    public TransactionalAuditTrail auditTrail(
            AuditProofProperties properties,
            AuditEventStore store,
            HashChain hashChain,
            Clock clock,
            IdGenerator idGenerator,
            ObjectProvider<AuditContextProvider> contextProvider,
            ObjectProvider<AuditDetailsSanitizer> detailsSanitizer
    ) {
        AuditTrail delegate = new DefaultAuditTrail(
                properties.getChainId(),
                store,
                hashChain,
                clock,
                idGenerator,
                contextProvider.getIfAvailable(AuditContextProvider::empty),
                detailsSanitizer.getIfAvailable(AuditDetailsSanitizer::identity)
        );
        return new TransactionalAuditTrail(delegate);
    }

    @Bean
    @ConditionalOnBean(AuditSigner.class)
    @ConditionalOnMissingBean
    public CheckpointVerifier checkpointVerifier(AuditSigner keyProvider) {
        return new CheckpointVerifier(keyProvider);
    }

    @Bean
    @ConditionalOnBean(AuditSigner.class)
    @ConditionalOnMissingBean
    public CheckpointService checkpointService(
            AuditEventStore store,
            AuditSigner keyProvider,
            Clock clock,
            IdGenerator idGenerator
    ) {
        return new CheckpointService(store, keyProvider, clock, idGenerator);
    }

    @Bean
    @ConditionalOnProperty(prefix = "audit-proof.checkpoints", name = "enabled", havingValue = "true")
    @ConditionalOnMissingBean
    public CheckpointScheduler auditCheckpointScheduler(
            ObjectProvider<CheckpointService> checkpointService,
            AuditProofProperties properties,
            ObjectProvider<AuditCheckpointAnchor> anchor
    ) {
        AuditProofProperties.Checkpoints checkpoints = properties.getCheckpoints();
        if (checkpoints == null) {
            checkpoints = new AuditProofProperties.Checkpoints();
        }
        return new CheckpointScheduler(
                checkpointService.getIfAvailable(),
                properties.getChainId(),
                checkpoints.getInitialDelay(),
                checkpoints.getFixedDelay(),
                anchor.getIfAvailable()
        );
    }

    @Bean
    @ConditionalOnBean({AuditArchive.class, CheckpointVerifier.class})
    @ConditionalOnMissingBean
    public AuditRetentionService auditRetentionService(
            AuditEventStore store,
            AuditArchive archive,
            CheckpointVerifier checkpointVerifier
    ) {
        return new AuditRetentionService(store, archive, checkpointVerifier);
    }

    @Bean
    @ConditionalOnMissingBean(AuditVerifier.class)
    public AuditVerifier auditVerifier(
            AuditEventStore store,
            HashChain hashChain,
            ObjectProvider<CheckpointVerifier> checkpointVerifier
    ) {
        CheckpointVerifier verifier = checkpointVerifier.getIfAvailable();
        if (verifier == null) {
            log.warn("No AuditSigner bean found. Checkpoint signatures will not be verified. "
                    + "Provide an AuditSigner for production use.");
        }
        return new AuditVerifier(store, hashChain, verifier, verifier != null);
    }

    @Bean
    public ApplicationRunner auditProofChainInitializer(
            ObjectProvider<JpaAuditEventStore> storeProvider,
            ObjectProvider<AuditSigner> signerProvider,
            AuditProofProperties properties
    ) {
        return args -> {
            if (properties.getKeys() != null
                    && properties.getKeys().isRequired()
                    && signerProvider.getIfAvailable() == null) {
                throw new IllegalStateException(
                        "audit-proof.keys.required=true but no AuditSigner bean is configured"
                );
            }
            storeProvider.ifAvailable(
                    store -> store.ensureChain(properties.getChainId())
            );
        };
    }
}
