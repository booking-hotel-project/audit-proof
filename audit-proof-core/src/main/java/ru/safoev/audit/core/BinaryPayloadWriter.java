package ru.safoev.audit.core;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Length-prefixed binary writer shared by audit and checkpoint payloads.
 */
final class BinaryPayloadWriter {

    private BinaryPayloadWriter() {
    }

    static void writeString(DataOutputStream out, String value) throws IOException {
        if (value == null) {
            out.writeInt(-1);
            return;
        }

        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    static void writeUuid(DataOutputStream out, UUID value) throws IOException {
        if (value == null) {
            out.writeBoolean(false);
            return;
        }

        out.writeBoolean(true);
        out.writeLong(value.getMostSignificantBits());
        out.writeLong(value.getLeastSignificantBits());
    }
}
