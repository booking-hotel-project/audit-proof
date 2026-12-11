package ru.safoev.audit.starter;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import ru.safoev.audit.core.AuditCheckpoint;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class S3AuditCheckpointAnchorTest {

    @Test
    void writesCheckpointWithObjectLock() {
        S3Client s3 = mock(S3Client.class);
        S3AuditCheckpointAnchor anchor = new S3AuditCheckpointAnchor(
                s3,
                "audit-bucket",
                "orders",
                ObjectLockMode.COMPLIANCE,
                365
        );
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(),
                "orders",
                4,
                "a".repeat(64),
                "c2lnbmF0dXJl",
                "key-1",
                Instant.parse("2026-01-01T00:00:00Z"),
                "Ed25519",
                2
        );

        anchor.anchor(checkpoint);

        ArgumentCaptor<PutObjectRequest> request = ArgumentCaptor.forClass(PutObjectRequest.class);
        verify(s3).putObject(request.capture(), any(RequestBody.class));
        assertThat(request.getValue().bucket()).isEqualTo("audit-bucket");
        assertThat(request.getValue().key())
                .isEqualTo("orders/orders/4-" + "a".repeat(64) + ".anchor");
        assertThat(request.getValue().objectLockMode()).isEqualTo(ObjectLockMode.COMPLIANCE);
        assertThat(request.getValue().objectLockRetainUntilDate()).isNotNull();
    }
}
