package ru.safoev.audit.starter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import ru.safoev.audit.core.AuditCheckpointAnchor;
import ru.safoev.audit.core.FilesystemAuditCheckpointAnchor;

import java.nio.file.Path;
import java.util.Locale;

/**
 * Auto-configures an optional checkpoint anchor.
 */
@AutoConfiguration(after = AuditProofAutoConfiguration.class)
@ConditionalOnProperty(prefix = "audit-proof", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(
        prefix = "audit-proof.anchor",
        name = "enabled",
        havingValue = "true"
)
@ConditionalOnProperty(
        prefix = "audit-proof.anchor",
        name = "provider",
        havingValue = "filesystem",
        matchIfMissing = true
)
public class AuditProofAnchorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(AuditCheckpointAnchor.class)
    public AuditCheckpointAnchor auditCheckpointAnchor(AuditProofProperties properties) {
        AuditProofProperties.Anchor anchor = properties.getAnchor();
        if (anchor == null) {
            throw new IllegalStateException("audit-proof.anchor configuration is missing");
        }
        String provider = anchor.getProvider() == null
                ? "filesystem"
                : anchor.getProvider().trim().toLowerCase(Locale.ROOT);
        return switch (provider) {
            case "filesystem" -> new FilesystemAuditCheckpointAnchor(Path.of(anchor.getDirectory()));
            default -> throw new IllegalStateException(
                    "Unsupported audit-proof.anchor.provider: " + provider
                            + ". Add the corresponding WORM adapter module for this provider."
            );
        };
    }
}
