package ru.safoev.audit.core;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.Objects;

/**
 * Deterministic binary encoding of a checkpoint payload.
 */
final class CheckpointPayloadEncoder {

    private static final String DOMAIN = "audit-proof-checkpoint";
    private static final int VERSION = 1;

    private CheckpointPayloadEncoder() {
    }

    static byte[] encode(
            String chainId,
            long sequence,
            String lastHash,
            String keyId,
            Instant createdAt
    ) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (sequence < 0) {
            throw new IllegalArgumentException("sequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(lastHash)) {
            throw new IllegalArgumentException("lastHash must be a 64-char SHA-256 hex string");
        }
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        Objects.requireNonNull(createdAt, "createdAt must not be null");

        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream();
             DataOutputStream out = new DataOutputStream(bytes)) {

            BinaryPayloadWriter.writeString(out, DOMAIN);
            out.writeInt(VERSION);
            BinaryPayloadWriter.writeString(out, chainId);
            out.writeLong(sequence);
            BinaryPayloadWriter.writeString(out, lastHash);
            BinaryPayloadWriter.writeString(out, keyId);
            out.writeLong(createdAt.getEpochSecond());
            out.writeInt(createdAt.getNano());

            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to encode checkpoint payload", e);
        }
    }
    static byte[] encodeV2(
            String chainId,
            long sequence,
            String lastHash,
            String keyId,
            String algorithm,
            Instant createdAt
    ) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (sequence < 0) {
            throw new IllegalArgumentException("sequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(lastHash)) {
            throw new IllegalArgumentException("lastHash must be a 64-char SHA-256 hex string");
        }
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        if (algorithm == null || algorithm.isBlank()) {
            throw new IllegalArgumentException("algorithm must not be blank");
        }
        Objects.requireNonNull(createdAt, "createdAt must not be null");

        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream();
             DataOutputStream out = new DataOutputStream(bytes)) {

            BinaryPayloadWriter.writeString(out, DOMAIN);
            out.writeInt(2);
            BinaryPayloadWriter.writeString(out, chainId);
            out.writeLong(sequence);
            BinaryPayloadWriter.writeString(out, lastHash);
            BinaryPayloadWriter.writeString(out, keyId);
            BinaryPayloadWriter.writeString(out, algorithm);
            out.writeLong(createdAt.getEpochSecond());
            out.writeInt(createdAt.getNano());

            out.flush();
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to encode checkpoint payload", e);
        }
    }
}
