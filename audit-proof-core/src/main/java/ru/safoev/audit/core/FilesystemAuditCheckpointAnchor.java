package ru.safoev.audit.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;

/**
 * Append-only filesystem checkpoint anchor for development and single-host
 * deployments.
 *
 * <p>This is not a substitute for object-lock/WORM storage: a local
 * administrator can delete the files. Use S3 Object Lock, Azure immutable
 * storage, GCS Bucket Lock or a transparency log in production.
 */
public final class FilesystemAuditCheckpointAnchor implements AuditCheckpointAnchor {

    private final Path directory;

    public FilesystemAuditCheckpointAnchor(Path directory) {
        this.directory = Objects.requireNonNull(directory, "directory must not be null");
    }

    @Override
    public void anchor(AuditCheckpoint checkpoint) {
        Objects.requireNonNull(checkpoint, "checkpoint must not be null");
        try {
            Files.createDirectories(directory);
            Path target = directory.resolve(fileName(checkpoint));
            if (Files.exists(target)) {
                return;
            }
            String content = content(checkpoint);
            try {
                Files.writeString(
                        target,
                        content,
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE
                );
            } catch (java.nio.file.FileAlreadyExistsException ignored) {
                // Another scheduler/process anchored the same checkpoint first.
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to write audit checkpoint anchor", e);
        }
    }

    private static String fileName(AuditCheckpoint checkpoint) {
        String chain = checkpoint.chainId().replaceAll("[^A-Za-z0-9._-]", "_");
        return chain + "-" + checkpoint.sequence() + "-" + checkpoint.lastHash() + ".anchor";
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
