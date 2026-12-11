package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class FilesystemAuditCheckpointAnchorTest {

    @Test
    void writesAnchorIdempotently(@TempDir Path directory) throws Exception {
        FilesystemAuditCheckpointAnchor anchor = new FilesystemAuditCheckpointAnchor(directory);
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(),
                "orders",
                7,
                "a".repeat(64),
                "c2lnbmF0dXJl",
                "key-1",
                Instant.parse("2026-01-01T00:00:00Z"),
                "Ed25519",
                2
        );

        anchor.anchor(checkpoint);
        anchor.anchor(checkpoint);

        List<Path> files;
        try (var stream = Files.list(directory)) {
            files = stream.toList();
        }
        assertThat(files).hasSize(1);
        String content = Files.readString(files.get(0));
        assertThat(content)
                .contains("chainId=orders")
                .contains("sequence=7")
                .contains("lastHash=" + "a".repeat(64))
                .contains("algorithm=Ed25519")
                .contains("payloadVersion=2");
    }
}
