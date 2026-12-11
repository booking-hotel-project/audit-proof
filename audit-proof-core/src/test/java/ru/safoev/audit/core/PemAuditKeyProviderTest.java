package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PemAuditKeyProviderTest {

    @Test
    void loadsPemKeysAndVerifiesCheckpoint() throws Exception {
        KeyPair keyPair = generateKeyPair();
        String privatePem = pem("PRIVATE KEY", keyPair.getPrivate().getEncoded());
        String publicPem = pem("PUBLIC KEY", keyPair.getPublic().getEncoded());

        PemAuditKeyProvider provider = PemAuditKeyProvider.fromPem(
                "key-1",
                privatePem,
                Map.of("key-1", publicPem)
        );

        assertThat(provider.keyId()).isEqualTo("key-1");
        assertThat(provider.verificationKey("key-1")).contains(keyPair.getPublic());
        assertThat(provider.verificationKey("unknown")).isEmpty();

        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
        new DefaultAuditTrail("default", store, new HashChain(), clock, IdGenerator.random(),
                AuditContextProvider.empty()).success("TEST", null, null, Map.of());
        AuditCheckpoint checkpoint = new CheckpointService(store, provider, clock, IdGenerator.random())
                .createCheckpoint("default");

        assertThat(new CheckpointVerifier(provider).verify(checkpoint)).isTrue();
    }

    @Test
    void loadsPemFiles(@TempDir Path directory) throws Exception {
        KeyPair keyPair = generateKeyPair();
        Path privateFile = directory.resolve("private.pem");
        Path publicFile = directory.resolve("public.pem");
        Files.writeString(privateFile, pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
        Files.writeString(publicFile, pem("PUBLIC KEY", keyPair.getPublic().getEncoded()));

        PemAuditKeyProvider provider = PemAuditKeyProvider.fromFiles(
                "key-1",
                privateFile,
                Map.of("key-1", publicFile)
        );

        assertThat(provider.signingKey()).isEqualTo(keyPair.getPrivate());
        assertThat(provider.verificationKey("key-1")).contains(keyPair.getPublic());
    }

    @Test
    void rejectsMissingCurrentVerificationKey() throws Exception {
        KeyPair keyPair = generateKeyPair();

        assertThatThrownBy(() -> PemAuditKeyProvider.fromPem(
                "key-1",
                pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()),
                Map.of()
        )).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("current key id");
    }

    @Test
    void rejectsInvalidPem() {
        assertThatThrownBy(() -> PemAuditKeyProvider.fromPem("key-1", "not a pem", Map.of()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsMismatchedKeyPair() throws Exception {
        KeyPair signing = generateKeyPair();
        KeyPair other = generateKeyPair();

        assertThatThrownBy(() -> PemAuditKeyProvider.fromPem(
                "key-1",
                pem("PRIVATE KEY", signing.getPrivate().getEncoded()),
                Map.of("key-1", pem("PUBLIC KEY", other.getPublic().getEncoded()))
        )).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("do not match");
    }

    private static KeyPair generateKeyPair() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private static String pem(String type, byte[] encoded) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(encoded);
        return "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";
    }
}
