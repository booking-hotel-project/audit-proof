package ru.safoev.audit.starter;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import software.amazon.awssdk.services.s3.S3Client;
import static org.mockito.Mockito.mock;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import ru.safoev.audit.core.AuditCheckpointAnchor;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class AuditProofAnchorAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    AuditProofAnchorAutoConfiguration.class,
                    AuditProofS3AnchorAutoConfiguration.class
            ))
            .withBean(S3Client.class, () -> mock(S3Client.class));

    @Test
    void createsFilesystemAnchorWhenEnabled(@TempDir Path directory) {
        AuditProofProperties properties = new AuditProofProperties();
        properties.getAnchor().setEnabled(true);
        properties.getAnchor().setProvider("filesystem");
        properties.getAnchor().setDirectory(directory.toString());

        contextRunner
                .withPropertyValues("audit-proof.anchor.enabled=true")
                .withBean(AuditProofProperties.class, () -> properties)
                .run(context -> assertThat(context).hasSingleBean(AuditCheckpointAnchor.class));
    }

    @Test
    void usesS3AnchorWhenConfigured() {
        AuditProofProperties properties = new AuditProofProperties();
        properties.getAnchor().setEnabled(true);
        properties.getAnchor().setProvider("s3");
        properties.getAnchor().getS3().setBucket("audit-worm");

        contextRunner
                .withPropertyValues(
                        "audit-proof.anchor.enabled=true",
                        "audit-proof.anchor.provider=s3"
                )
                .withBean(AuditProofProperties.class, () -> properties)
                .run(context -> {
                    assertThat(context).hasSingleBean(AuditCheckpointAnchor.class);
                    assertThat(context).hasSingleBean(S3AuditCheckpointAnchor.class);
                });
    }

    @Test
    void doesNotCreateAnchorByDefault() {
        AuditProofProperties properties = new AuditProofProperties();

        contextRunner
                .withBean(AuditProofProperties.class, () -> properties)
                .run(context -> assertThat(context).doesNotHaveBean(AuditCheckpointAnchor.class));
    }
}
