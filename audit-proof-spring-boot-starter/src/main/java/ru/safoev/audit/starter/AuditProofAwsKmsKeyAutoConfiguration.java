package ru.safoev.audit.starter;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import ru.safoev.audit.core.AuditSignatureAlgorithm;
import ru.safoev.audit.core.AuditSigner;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

/**
 * Auto-configures AWS KMS signing when the optional KMS adapter is present.
 */
@AutoConfiguration(before = AuditProofKeyAutoConfiguration.class)
@ConditionalOnClass(KmsClient.class)
@ConditionalOnProperty(prefix = "audit-proof.keys", name = "enabled", havingValue = "true")
@ConditionalOnProperty(
        prefix = "audit-proof.keys",
        name = "provider",
        havingValue = "aws-kms"
)
@ConditionalOnMissingBean(AuditSigner.class)
public class AuditProofAwsKmsKeyAutoConfiguration {

    @Bean
    public AuditSigner awsKmsAuditSigner(
            AuditProofProperties properties,
            ObjectProvider<KmsClient> kmsClient
    ) {
        AuditProofProperties.Keys keys = properties.getKeys();
        if (keys == null || keys.getKeyId() == null || keys.getKeyId().isBlank()) {
            throw new IllegalStateException("audit-proof.keys.key-id must be set for AWS KMS");
        }
        if (keys.getAwsKms() == null || keys.getAwsKms().getKeyId() == null
                || keys.getAwsKms().getKeyId().isBlank()) {
            throw new IllegalStateException("audit-proof.keys.aws-kms.key-id must be set");
        }
        AuditSignatureAlgorithm algorithm = AuditSignatureAlgorithm.fromId(keys.getAlgorithm());
        KmsClient client = kmsClient.getIfAvailable(() -> {
            var builder = KmsClient.builder();
            String region = keys.getAwsKms().getRegion();
            if (region != null && !region.isBlank()) {
                builder.region(Region.of(region));
            }
            String endpoint = keys.getAwsKms().getEndpoint();
            if (endpoint != null && !endpoint.isBlank()) {
                builder.endpointOverride(java.net.URI.create(endpoint));
            }
            return builder.build();
        });
        return new AwsKmsAuditSigner(
                keys.getKeyId(),
                keys.getAwsKms().getKeyId(),
                algorithm,
                client
        );
    }
}
