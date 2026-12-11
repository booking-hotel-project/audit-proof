package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

class AutoAuditSignerTest {

    @Test
    void generatesAndReusesEd25519KeyPair(@TempDir Path directory) throws Exception {
        PemAuditSigner first = AutoAuditSigner.loadOrCreate(
                "local-key", AuditSignatureAlgorithm.ED25519, directory, 3072
        );
        PemAuditSigner second = AutoAuditSigner.loadOrCreate(
                "local-key", AuditSignatureAlgorithm.ED25519, directory, 3072
        );

        PublicKey firstKey = first.verificationKey("local-key").orElseThrow();
        PublicKey secondKey = second.verificationKey("local-key").orElseThrow();
        assertThat(Arrays.equals(firstKey.getEncoded(), secondKey.getEncoded())).isTrue();
        assertThat(Files.exists(directory.resolve("audit-private.pem"))).isTrue();
        assertThat(Files.exists(directory.resolve("audit-public.pem"))).isTrue();
    }

    @Test
    void generatesAndReusesEcdsaKeyPair(@TempDir Path directory) throws Exception {
        PemAuditSigner first = AutoAuditSigner.loadOrCreate(
                "ec-key", AuditSignatureAlgorithm.ECDSA_P256_SHA256, directory, 3072
        );
        PemAuditSigner second = AutoAuditSigner.loadOrCreate(
                "ec-key", AuditSignatureAlgorithm.ECDSA_P256_SHA256, directory, 3072
        );

        assertThat(first.algorithm()).isEqualTo("ECDSA_P256_SHA256");
        assertThat(first.verificationKey("ec-key")).isPresent();
        assertThat(second.verificationKey("ec-key")).isPresent();
    }
}
