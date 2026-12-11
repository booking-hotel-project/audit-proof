package ru.safoev.audit.starter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;

import java.util.Locale;

/**
 * Auto-configures the S3 Object Lock anchor when the S3 adapter is present.
 */
@AutoConfiguration(after = AuditProofAutoConfiguration.class)
@ConditionalOnClass(S3Client.class)
@ConditionalOnProperty(
        prefix = "audit-proof.anchor",
        name = "provider",
        havingValue = "s3"
)
@ConditionalOnProperty(
        prefix = "audit-proof.anchor",
        name = "enabled",
        havingValue = "true"
)
public class AuditProofS3AnchorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public S3AuditCheckpointAnchor auditCheckpointAnchor(
            S3Client s3Client,
            AuditProofProperties properties
    ) {
        AuditProofProperties.Anchor anchor = properties.getAnchor();
        AuditProofProperties.Anchor.S3 s3 = anchor == null ? null : anchor.getS3();
        if (s3 == null || s3.getBucket() == null || s3.getBucket().isBlank()) {
            throw new IllegalStateException(
                    "audit-proof.anchor.s3.bucket must be set when provider=s3"
            );
        }
        ObjectLockMode mode;
        try {
            mode = ObjectLockMode.valueOf(
                    (s3.getMode() == null ? "COMPLIANCE" : s3.getMode())
                            .trim().toUpperCase(Locale.ROOT)
            );
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    "audit-proof.anchor.s3.mode must be COMPLIANCE or GOVERNANCE",
                    e
            );
        }
        return new S3AuditCheckpointAnchor(
                s3Client,
                s3.getBucket(),
                s3.getPrefix(),
                mode,
                s3.getRetentionDays()
        );
    }
}
