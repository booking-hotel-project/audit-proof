package ru.safoev.audit.core;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Deterministic binary encoding of an audit event.
 *
 * <p>The format is fixed and versioned. Strings are length-prefixed, so
 * separators inside values cannot affect the resulting hash. JSON
 * canonicalization is intentionally not used.
 */
final class CanonicalPayloadEncoder {

    private static final String DOMAIN = "audit-proof";
    private static final int VERSION = 1;

    private CanonicalPayloadEncoder() {
    }

    static byte[] encode(
            String chainId,
            long sequence,
            String prevHash,
            AuditEventDraft draft
    ) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (sequence <= 0) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        if (!Hashes.isSha256Hex(prevHash)) {
            throw new IllegalArgumentException("prevHash must be a 64-char SHA-256 hex string");
        }
        Objects.requireNonNull(draft, "draft must not be null");

        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream();
             DataOutputStream out = new DataOutputStream(bytes)) {

            BinaryPayloadWriter.writeString(out, DOMAIN);
            out.writeInt(VERSION);
            BinaryPayloadWriter.writeString(out, chainId);
            out.writeLong(sequence);
            BinaryPayloadWriter.writeString(out, prevHash);
            BinaryPayloadWriter.writeString(out, draft.eventType());
            BinaryPayloadWriter.writeString(out, draft.outcome().name());
            BinaryPayloadWriter.writeUuid(out, draft.actorId());
            BinaryPayloadWriter.writeUuid(out, draft.targetId());
            BinaryPayloadWriter.writeString(out, draft.requestId());
            BinaryPayloadWriter.writeString(out, draft.ipAddress());
            BinaryPayloadWriter.writeString(out, draft.userAgent());
            BinaryPayloadWriter.writeString(out, draft.errorCode());

            Instant occurredAt = draft.occurredAt();
            out.writeLong(occurredAt.getEpochSecond());
            out.writeInt(occurredAt.getNano());

            List<Map.Entry<String, String>> entries = new ArrayList<>(draft.details().entrySet());
            entries.sort(Map.Entry.comparingByKey());
            out.writeInt(entries.size());
            for (Map.Entry<String, String> entry : entries) {
                BinaryPayloadWriter.writeString(out, entry.getKey());
                BinaryPayloadWriter.writeString(out, entry.getValue());
            }

            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to encode audit payload", e);
        }
    }
}
