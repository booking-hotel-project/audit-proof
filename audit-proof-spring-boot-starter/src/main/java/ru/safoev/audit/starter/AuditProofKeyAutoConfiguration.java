package ru.safoev.audit.starter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.Resource;
import ru.safoev.audit.core.AuditSignatureAlgorithm;
import ru.safoev.audit.core.AuditSigner;
import ru.safoev.audit.core.AutoAuditSigner;
import ru.safoev.audit.core.KeyStoreAuditSigner;
import ru.safoev.audit.core.PemAuditSigner;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Creates a local key signer from the configured provider.
 *
 * <p>KMS/HSM implementations should be provided as {@link AuditSigner} beans;
 * this auto-configuration backs off when one exists.
 */
@AutoConfiguration(before = AuditProofAutoConfiguration.class)
@ConditionalOnProperty(prefix = "audit-proof.keys", name = "enabled", havingValue = "true")
public class AuditProofKeyAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AuditProofKeyAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(AuditSigner.class)
    public AuditSigner auditSigner(AuditProofProperties properties) {
        AuditProofProperties.Keys keys = properties.getKeys();
        if (keys == null) {
            throw new IllegalStateException("audit-proof.keys configuration is missing");
        }
        String provider = keys.getProvider() == null
                ? "pem"
                : keys.getProvider().trim().toLowerCase(Locale.ROOT);
        AuditSignatureAlgorithm algorithm = AuditSignatureAlgorithm.fromId(
                keys.getAlgorithm() == null ? "Ed25519" : keys.getAlgorithm()
        );

        return switch (provider) {
            case "pem" -> pemSigner(keys, algorithm);
            case "auto" -> autoSigner(keys, algorithm);
            case "vault" -> vaultSigner(keys, algorithm);
            case "env" -> envSigner(keys, algorithm);
            case "keystore" -> keystoreSigner(keys, algorithm);
            case "custom" -> throw new IllegalStateException(
                    "audit-proof.keys.provider=custom requires an application-provided AuditSigner bean"
            );
            default -> throw new IllegalStateException(
                    "Unsupported audit-proof.keys.provider: " + provider
                            + ". Supported local providers: pem, auto, custom. "
                            + "Add the corresponding KMS adapter module for cloud providers."
            );
        };
    }

    private AuditSigner pemSigner(AuditProofProperties.Keys keys, AuditSignatureAlgorithm algorithm) {
        requireKeyId(keys);
        if (keys.getPrivateKey() == null) {
            throw new IllegalStateException(
                    "audit-proof.keys.private-key must be set when provider=pem"
            );
        }
        if (keys.getPublicKeys() == null || keys.getPublicKeys().isEmpty()) {
            throw new IllegalStateException(
                    "audit-proof.keys.public-keys must not be empty when provider=pem"
            );
        }

        Map<String, String> publicPems = new LinkedHashMap<>();
        keys.getPublicKeys().forEach((keyId, resource) -> publicPems.put(keyId, read(resource)));
        AuditSigner signer = PemAuditSigner.fromPem(
                keys.getKeyId(),
                algorithm,
                read(keys.getPrivateKey()),
                publicPems
        );
        log.info("Loaded audit key '{}' from PEM resources using {}", keys.getKeyId(), algorithm.id());
        return signer;
    }

    private AuditSigner vaultSigner(AuditProofProperties.Keys keys, AuditSignatureAlgorithm algorithm) {
        requireKeyId(keys);
        AuditProofProperties.Vault vault = keys.getVault();
        if (vault == null) {
            throw new IllegalStateException("audit-proof.keys.vault configuration is missing");
        }
        AuditSigner signer = new VaultTransitAuditSigner(
                keys.getKeyId(),
                algorithm,
                vault.getUri(),
                vault.getToken(),
                vault.getMount(),
                vault.getKeyName()
        );
        log.info("Loaded audit key '{}' from Vault Transit using {}", keys.getKeyId(), algorithm.id());
        return signer;
    }
    private AuditSigner envSigner(AuditProofProperties.Keys keys, AuditSignatureAlgorithm algorithm) {
        requireKeyId(keys);
        AuditProofProperties.Env env = keys.getEnv();
        if (env == null || env.getPrivateKey() == null || env.getPrivateKey().isBlank()
                || env.getPublicKey() == null || env.getPublicKey().isBlank()) {
            throw new IllegalStateException(
                    "audit-proof.keys.env.private-key and public-key must be set when provider=env"
            );
        }
        AuditSigner signer = PemAuditSigner.fromPem(
                keys.getKeyId(), algorithm, env.getPrivateKey(),
                java.util.Map.of(keys.getKeyId(), env.getPublicKey())
        );
        log.info("Loaded audit key '{}' from environment using {}", keys.getKeyId(), algorithm.id());
        return signer;
    }

    private AuditSigner keystoreSigner(AuditProofProperties.Keys keys, AuditSignatureAlgorithm algorithm) {
        requireKeyId(keys);
        AuditProofProperties.Keystore keystore = keys.getKeystore();
        if (keystore == null || keystore.getPath() == null || keystore.getPath().isBlank()
                || keystore.getPassword() == null || keystore.getAlias() == null
                || keystore.getAlias().isBlank()) {
            throw new IllegalStateException(
                    "audit-proof.keys.keystore.path, password and alias must be set when provider=keystore"
            );
        }
        char[] keyPassword = keystore.getKeyPassword() == null
                ? keystore.getPassword().toCharArray()
                : keystore.getKeyPassword().toCharArray();
        AuditSigner signer = KeyStoreAuditSigner.fromKeyStore(
                keys.getKeyId(), algorithm, java.nio.file.Path.of(keystore.getPath()),
                keystore.getType(), keystore.getPassword().toCharArray(), keystore.getAlias(), keyPassword
        );
        log.info("Loaded audit key '{}' from keystore using {}", keys.getKeyId(), algorithm.id());
        return signer;
    }

    private AuditSigner autoSigner(AuditProofProperties.Keys keys, AuditSignatureAlgorithm algorithm) {
        requireKeyId(keys);
        AuditProofProperties.Auto auto = keys.getAuto();
        if (auto == null || auto.getDirectory() == null || auto.getDirectory().isBlank()) {
            throw new IllegalStateException(
                    "audit-proof.keys.auto.directory must be set when provider=auto"
            );
        }
        AuditSigner signer = AutoAuditSigner.loadOrCreate(
                keys.getKeyId(),
                algorithm,
                Path.of(auto.getDirectory()),
                auto.getRsaKeySize()
        );
        log.warn("Using local auto-generated audit key '{}' in '{}' using {}. "
                        + "This mode is intended for development or a single controlled host.",
                keys.getKeyId(), auto.getDirectory(), algorithm.id());
        return signer;
    }

    private static void requireKeyId(AuditProofProperties.Keys keys) {
        if (keys.getKeyId() == null || keys.getKeyId().isBlank()) {
            throw new IllegalStateException(
                    "audit-proof.keys.key-id must be set when audit-proof.keys.enabled=true"
            );
        }
    }

    private static String read(Resource resource) {
        if (resource == null) {
            throw new IllegalStateException("Audit key resource must not be null");
        }
        try (InputStream input = resource.getInputStream()) {
            return new String(input.readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read audit key resource: " + resource, e);
        }
    }
}
