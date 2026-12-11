package ru.safoev.audit.starter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import ru.safoev.audit.core.AuditQueryService;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.web.AuditController;
import ru.safoev.audit.web.AuditWebExceptionHandler;
import ru.safoev.audit.web.WebAuditContextProvider;

/**
 * Auto-configures the read-only audit HTTP API.
 */
@AutoConfiguration(after = AuditProofAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({AuditController.class, WebAuditContextProvider.class})
@ConditionalOnProperty(prefix = "audit-proof", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "audit-proof.web", name = "enabled", havingValue = "true", matchIfMissing = true)
public class AuditProofWebAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AuditController auditController(
            AuditQueryService queryService,
            AuditVerifier verifier,
            AuditProofProperties properties
    ) {
        return new AuditController(queryService, verifier, properties.getChainId());
    }

    @Bean
    @ConditionalOnMissingBean
    public AuditWebExceptionHandler auditWebExceptionHandler() {
        return new AuditWebExceptionHandler();
    }
}
