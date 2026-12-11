package ru.safoev.audit.starter;

import org.aspectj.lang.annotation.Aspect;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import ru.safoev.audit.aop.AuditActorProvider;
import ru.safoev.audit.aop.AuditAspect;
import ru.safoev.audit.aop.AuditExceptionRecorder;
import ru.safoev.audit.core.AuditTrail;

/**
 * Auto-configures annotation-based auditing.
 */
@AutoConfiguration(after = AuditProofAutoConfiguration.class)
@ConditionalOnClass({Aspect.class, AuditAspect.class})
@ConditionalOnBean(AuditTrail.class)
@ConditionalOnProperty(prefix = "audit-proof", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(
        prefix = "audit-proof.annotations",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = true
)
public class AuditProofAnnotationAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AuditExceptionRecorder auditExceptionRecorder(AuditTrail auditTrail) {
        return new TransactionalAuditExceptionRecorder(auditTrail);
    }

    @Bean
    @ConditionalOnMissingBean
    public AuditAspect auditAspect(
            AuditTrail auditTrail,
            ObjectProvider<AuditActorProvider> actorProvider,
            ObjectProvider<AuditExceptionRecorder> exceptionRecorder
    ) {
        return new AuditAspect(
                auditTrail,
                actorProvider.getIfAvailable(AuditActorProvider::empty),
                exceptionRecorder.getIfAvailable()
        );
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.security.core.context.SecurityContextHolder")
    static class SecurityActorConfiguration {

        @Bean
        @ConditionalOnMissingBean(AuditActorProvider.class)
        AuditActorProvider securityAuditActorProvider() {
            return new SecurityContextAuditActorProvider();
        }
    }
}
