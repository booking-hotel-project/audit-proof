package ru.safoev.audit.core;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;

/**
 * Loads a local PEM key pair, generating one only when both files are absent.
 *
 * <p>This provider is intended for development and single-host deployments.
 * The directory should be outside the application package and backed up.
 * Generation is protected by an inter-process file lock and atomic file moves.
 */
public final class AutoAuditSigner {

    private static final String PRIVATE_FILE = "audit-private.pem";
    private static final String PUBLIC_FILE = "audit-public.pem";

    private AutoAuditSigner() {
    }

    public static PemAuditSigner loadOrCreate(
            String keyId,
            AuditSignatureAlgorithm algorithm,
            Path directory,
            int rsaKeySize
    ) {
        Objects.requireNonNull(directory, "directory must not be null");
        if (directory.toString().isBlank()) {
            throw new IllegalArgumentException("directory must not be blank");
        }
        try {
            Files.createDirectories(directory);
            Path lockFile = directory.resolve(".audit-proof-key.lock");
            try (FileChannel channel = FileChannel.open(
                    lockFile,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE
            ); FileLock ignored = channel.lock()) {
                Path privateFile = directory.resolve(PRIVATE_FILE);
                Path publicFile = directory.resolve(PUBLIC_FILE);
                boolean privateExists = Files.exists(privateFile);
                boolean publicExists = Files.exists(publicFile);
                if (privateExists != publicExists) {
                    throw new IllegalStateException(
                            "Incomplete audit key pair in " + directory
                                    + ": both " + PRIVATE_FILE + " and " + PUBLIC_FILE
                                    + " must exist"
                    );
                }
                if (privateExists) {
                    return PemAuditSigner.fromFiles(
                            keyId,
                            algorithm,
                            privateFile,
                            Map.of(keyId, publicFile)
                    );
                }
                KeyPair keyPair = generate(algorithm, rsaKeySize);
                writeAtomic(privateFile, pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
                setOwnerOnly(privateFile);
                writeAtomic(publicFile, pem("PUBLIC KEY", keyPair.getPublic().getEncoded()));
                setReadable(publicFile);
                return PemAuditSigner.fromFiles(
                        keyId,
                        algorithm,
                        privateFile,
                        Map.of(keyId, publicFile)
                );
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize audit key directory " + directory, e);
        }
    }

    private static KeyPair generate(AuditSignatureAlgorithm algorithm, int rsaKeySize)
            throws IOException {
        try {
            return switch (algorithm) {
                case ED25519 -> KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                case ECDSA_P256_SHA256 -> ecKeyPair("secp256r1");
                case ECDSA_P384_SHA384 -> ecKeyPair("secp384r1");
                case ECDSA_P521_SHA512 -> ecKeyPair("secp521r1");
                case RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512 -> rsaKeyPair(rsaKeySize);
            };
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to generate " + algorithm.id() + " key pair", e);
        }
    }

    private static KeyPair ecKeyPair(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static KeyPair rsaKeyPair(int rsaKeySize) throws GeneralSecurityException {
        int size = rsaKeySize < 2048 ? 3072 : rsaKeySize;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(size);
        return generator.generateKeyPair();
    }

    private static void setOwnerOnly(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (IOException | UnsupportedOperationException ignored) {
            // Windows/non-POSIX filesystems: permissions must be managed externally.
        }
    }

    private static void setReadable(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"));
        } catch (IOException | UnsupportedOperationException ignored) {
            // Windows/non-POSIX filesystems: permissions must be managed externally.
        }
    }

    private static void writeAtomic(Path target, String content) throws IOException {
        Path temporary = Files.createTempFile(target.getParent(), ".audit-key-", ".tmp");
        try {
            Files.writeString(temporary, content, StandardCharsets.US_ASCII);
            try {
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicMoveFailure) {
                Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static String pem(String type, byte[] der) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + type + "-----\n"
                + base64
                + "\n-----END " + type + "-----\n";
    }
}
