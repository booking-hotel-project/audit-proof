package ru.safoev.audit.starter;

import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditCheckpointAnchor;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * S3 Object Lock checkpoint anchor.
 *
 * <p>The bucket must be created with Object Lock enabled, and the application
 * identity should have PutObject permission but not DeleteObject permission.
 * Use the same object key for retries; Object Lock versioning keeps the
 * immutable history.
 */
public final class S3AuditCheckpointAnchor implements AuditCheckpointAnchor {

    private final S3Client s3;
    private final String bucket;
    private final String prefix;
    private final ObjectLockMode mode;
    private final int retentionDays;

    public S3AuditCheckpointAnchor(
            S3Client s3,
            String bucket,
            String prefix,
            ObjectLockMode mode,
            int retentionDays
    ) {
        this.s3 = Objects.requireNonNull(s3, "s3 must not be null");
        if (bucket == null || bucket.isBlank()) {
            throw new IllegalArgumentException("bucket must not be blank");
        }
        if (retentionDays < 1) {
            throw new IllegalArgumentException("retentionDays must be >= 1");
        }
        this.bucket = bucket;
        this.prefix = sanitizePrefix(prefix);
        this.mode = Objects.requireNonNull(mode, "mode must not be null");
        this.retentionDays = retentionDays;
    }

    @Override
    public void anchor(AuditCheckpoint checkpoint) {
        Objects.requireNonNull(checkpoint, "checkpoint must not be null");
        String key = objectKey(checkpoint);
        PutObjectRequest request = PutObjectRequest.builder()
                .bucket(bucket)
                .key(key)
                .contentType("text/plain")
                .objectLockMode(mode)
                .objectLockRetainUntilDate(Instant.now().plus(Duration.ofDays(retentionDays)))
                .build();
        s3.putObject(request, RequestBody.fromString(content(checkpoint)));
    }

    private String objectKey(AuditCheckpoint checkpoint) {
        String chain = checkpoint.chainId().replaceAll("[^A-Za-z0-9._-]", "_");
        String key = chain + "/" + checkpoint.sequence() + "-" + checkpoint.lastHash() + ".anchor";
        return prefix.isBlank() ? key : prefix + "/" + key;
    }

    private static String sanitizePrefix(String prefix) {
        if (prefix == null || prefix.isBlank()) {
            return "";
        }
        return prefix.replace('\\', '/').replaceAll("^/+|/+$", "");
    }

    private static String content(AuditCheckpoint checkpoint) {
        return "chainId=" + checkpoint.chainId() + "\n"
                + "checkpointId=" + checkpoint.id() + "\n"
                + "sequence=" + checkpoint.sequence() + "\n"
                + "lastHash=" + checkpoint.lastHash() + "\n"
                + "signature=" + checkpoint.signature() + "\n"
                + "keyId=" + checkpoint.keyId() + "\n"
                + "algorithm=" + checkpoint.algorithm() + "\n"
                + "payloadVersion=" + checkpoint.payloadVersion() + "\n"
                + "createdAt=" + checkpoint.createdAt() + "\n";
    }
}
