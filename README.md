# audit-proof

Tamper-evident audit trail for Java 21 and Spring Boot 3.5.

`audit-proof` records application events in an append-only SHA-256 hash chain.
Periodic signed checkpoints make a full-chain rewrite detectable even if an
attacker has write access to the audit database.

## Modules

| Module | Purpose |
| --- | --- |
| `audit-proof-core` | Framework-agnostic domain, canonical payload, hash chain, verifier, signed checkpoints, SPI, in-memory store |
| `audit-proof-aop` | `@Audit`/`@AuditDetail` annotations, SpEL metadata and Spring AOP aspect |
| `audit-proof-jpa` | JPA entities, repositories, transactional store, query service, Liquibase changelog |
| `audit-proof-web` | Read-only Spring MVC API: query, verify, checkpoints |
| `audit-proof-spring-boot-starter` | Auto-configuration, properties, transactional `AuditTrail`, optional web API |
| `audit-proof-demo` | Runnable Spring Boot demo with H2 or PostgreSQL |

The core has no Spring dependency. The JPA, web and starter modules target
Spring Boot 3.5 / Jakarta and PostgreSQL 14+; tests use H2, the demo uses H2 in PostgreSQL mode.

## What it guarantees

- Every event is appended with a monotonically increasing sequence.
- Each event hash covers `chainId`, `sequence`, `prevHash`, all event fields
  and canonical details.
- Details are serialized as a deterministic length-prefixed binary payload,
  not JSON, so map iteration order and whitespace cannot change the hash.
- Events are chained: an event cannot be modified, removed or reordered
  without breaking the chain.
- Checkpoints are signed with a configurable algorithm (Ed25519 by default) and stored separately from events.
- The verifier detects modified, deleted and reordered events, invalid
  checkpoint signatures and checkpoint/hash mismatches.

Hash chains alone are not tamper-proof against an attacker with database
access: the attacker can recompute the entire chain. Signed checkpoints make
that attack detectable as long as the private key stays outside the database.
For stronger guarantees, anchor checkpoint hashes in WORM storage or an
external timestamping service.

## Requirements

- Java 21+
- Maven 3.9+
- PostgreSQL 14+ for production (H2 is used by the demo and tests)

## Core quick start

```java
AuditEventStore store = new InMemoryAuditEventStore(); // tests/demo only
AuditTrail auditTrail = new DefaultAuditTrail("default", store);

AuditEvent event = auditTrail.success(
        "USER_REGISTERED",
        actorId,
        targetId,
        Map.of("email", "u***@example.com")
);

VerificationResult result = new AuditVerifier(store, new HashChain())
        .verify("default");

if (!result.valid()) {
    System.out.println("Broken at sequence " + result.firstBrokenSequence()
            + ": " + result.reason());
}
```

### Checkpoints and keys

```java
AuditKeyProvider keys = PemAuditKeyProvider.fromFiles(
        "2026-01",
        Path.of("/etc/audit/private.pem"),
        Map.of("2026-01", Path.of("/etc/audit/public-2026-01.pem"))
);

CheckpointService checkpoints = new CheckpointService(
        store,
        keys,
        Clock.systemUTC(),
        IdGenerator.random()
);

AuditCheckpoint checkpoint = checkpoints.createCheckpoint("default");

AuditVerifier verifier = new AuditVerifier(
        store,
        new HashChain(),
        new CheckpointVerifier(keys)
);
```

`AuditSigner` supplies checkpoint signing and verification; the starter can
create a local PEM/auto/env/keystore signer, Vault Transit or AWS KMS signer, or use an
application-provided bean. The public-key map supports rotation.
In production prefer a KMS or secret manager implementation.

### PII

Use `AuditDetailsSanitizer` to mask or remove PII before details enter the
chain:

```java
AuditDetailsSanitizer sanitizer = details -> {
    Map<String, String> sanitized = new LinkedHashMap<>(details);
    sanitized.computeIfPresent("email", (key, value) -> "***");
    return sanitized;
};

AuditTrail auditTrail = new DefaultAuditTrail(
        "default",
        store,
        new HashChain(),
        Clock.systemUTC(),
        IdGenerator.random(),
        AuditContextProvider.empty(),
        sanitizer
);
```

Never put passwords, raw access tokens or private keys into `details`.
Sanitization happens before hashing, so masked values are part of the chain.

## Spring Boot starter

The `0.1.0` release is prepared for Maven Central under
`io.github.safoevdaler.audit`. Once it is published, add the starter:

```xml
<dependency>
    <groupId>io.github.safoevdaler.audit</groupId>
    <artifactId>audit-proof-spring-boot-starter</artifactId>
    <version>0.1.0</version>
</dependency>
```

Until the release is available in Central, build the library from source and
install the modules into the local Maven repository:

```bash
mvn -DskipTests install
```

Consumers that clone the repository need Java 21 and Maven 3.9+. See
[RELEASING.md](RELEASING.md) for the publication process.

Minimal configuration:

```yaml
audit-proof:
  enabled: true
  chain-id: default
  web:
    enabled: true
```

The starter creates:

- `JpaAuditEventStore` and `JpaAuditQueryService`;
- a transactional `AuditTrail` backed by `DefaultAuditTrail`;
- annotation-based `@Audit` support when `audit-proof-aop` is on the classpath;
- `AuditVerifier`, and `CheckpointService`/`CheckpointVerifier` when an
  `AuditSigner` bean exists;
- local PEM/auto/env/keystore, Vault Transit or AWS KMS signing when configured;
- an optional filesystem or S3 Object Lock checkpoint anchor;
- a servlet `AuditContextProvider` for request id, client IP and user agent;
- the read-only `/audit` HTTP API when `audit-proof.web.enabled=true`;
- a checkpoint scheduler when `audit-proof.checkpoints.enabled=true`;
- an `AuditRetentionService` when `AuditArchive` and `CheckpointVerifier` beans exist;
- a secure-by-default Spring Security filter chain when Spring Security is on
  the classpath and the application has no `SecurityFilterChain` bean; all
  endpoints require authentication, including `/audit/**`.

### Keys

The starter creates an `AuditSigner` from configuration. Supported local
providers are `pem`, `auto`, `env` and `keystore`; `vault` uses Vault Transit and `aws-kms` uses
AWS KMS. Applications can also provide their own `AuditSigner` bean.

Supported algorithm ids:

- `Ed25519` - default for local keys;
- `ECDSA_P256_SHA256`, `ECDSA_P384_SHA384`, `ECDSA_P521_SHA512`;
- `RSA_PSS_SHA256`, `RSA_PSS_SHA384`, `RSA_PSS_SHA512`.

PEM example:

```yaml
audit-proof:
  keys:
    enabled: true
    provider: pem
    algorithm: Ed25519
    key-id: 2026-01
    private-key: file:/run/secrets/audit-private.pem
    public-keys:
      2026-01: file:/run/secrets/audit-public-2026-01.pem
```

Local auto-generated key for development or a controlled single host:

```yaml
audit-proof:
  keys:
    enabled: true
    provider: auto
    algorithm: Ed25519
    key-id: local-orders
    auto:
      directory: ${user.home}/.audit-proof/orders/keys
```

The first start generates `audit-private.pem` and `audit-public.pem`; later
starts load the same pair. The directory should be backed up. Do not use
auto-generation when multiple hosts share a database without shared key
storage.

Environment-based PEM (values should come from a secret manager):

```yaml
audit-proof:
  keys:
    enabled: true
    provider: env
    algorithm: Ed25519
    key-id: env-2026-01
    env:
      private-key: ${AUDIT_PRIVATE_KEY}
      public-key: ${AUDIT_PUBLIC_KEY}
```

PKCS#12/JKS keystore:

```yaml
audit-proof:
  keys:
    enabled: true
    provider: keystore
    algorithm: ECDSA_P256_SHA256
    key-id: keystore-2026-01
    keystore:
      path: /run/secrets/audit.p12
      type: PKCS12
      password: ${AUDIT_KEYSTORE_PASSWORD}
      alias: audit-proof
      key-password: ${AUDIT_KEY_PASSWORD}
```

Set `audit-proof.keys.required=true` to make startup fail when no signer is configured.

Vault Transit:

```yaml
audit-proof:
  keys:
    enabled: true
    provider: vault
    algorithm: Ed25519
    key-id: vault-2026-01
    vault:
      uri: https://vault.example.com
      token: ${VAULT_TOKEN}
      mount: transit
      key-name: audit-proof-orders
```

AWS KMS:

```yaml
audit-proof:
  keys:
    enabled: true
    provider: aws-kms
    algorithm: ECDSA_P256_SHA256
    key-id: audit-kms-2026-01
    aws-kms:
      region: eu-central-1
      key-id: alias/audit-proof-orders
```

The KMS key must support the selected algorithm. AWS KMS uses ECDSA/RSA for
this adapter, not Ed25519. The application needs a `KmsClient` bean or the
adapter's default AWS credential chain.

For a custom KMS/HSM, provide an `AuditSigner` bean; the starter backs off
when one exists.

Without any signer the application still starts and the trail works, but
checkpoints are unsigned and `/audit/verify` is chain-only. This is not
recommended for production.

### Checkpoint anchor / WORM

The optional anchor writes signed checkpoint metadata outside the audit DB.
The filesystem provider is for development:

```yaml
audit-proof:
  anchor:
    enabled: true
    provider: filesystem
    directory: ./anchors
```

S3 Object Lock is available when `software.amazon.awssdk:s3` is on the
classpath and an `S3Client` bean exists:

```yaml
audit-proof:
  anchor:
    enabled: true
    provider: s3
    s3:
      bucket: audit-proof-worm
      prefix: orders
      retention-days: 3650
      mode: COMPLIANCE
```

The S3 bucket must be created with Object Lock enabled. Give the application
PutObject permission, not DeleteObject permission. The filesystem adapter is
not true WORM; use S3 Object Lock, Azure immutable storage, GCS Bucket Lock or
a transparency log in production.

Inject the trail:

```java
@Service
class RegistrationService {

    private final AuditTrail auditTrail;

    RegistrationService(AuditTrail auditTrail) {
        this.auditTrail = auditTrail;
    }

    void register(User user) {
        auditTrail.success(
                "USER_REGISTERED",
                user.id(),
                null,
                Map.of("email", "u***@example.com")
        );
    }
}
```

The starter's `AuditTrail` bean is a transactional proxy. It keeps the chain
row locked from `lockChain` until `append` commits. Do not call
`JpaAuditEventStore` directly outside a transaction.

The trail participates in the caller transaction. If the surrounding business
transaction rolls back, its audit event also rolls back. For independent
failure auditing, write the audit event after the business transaction
completes or use an outbox with a separate transaction.

### Annotation-based auditing

The starter includes the AOP module. Put `@Audit` on a public service method:

```java
@Audit(
        eventType = "ORDER_CREATED",
        targetId = "#result.id",
        details = {
                @AuditDetail(key = "customerId", value = "#request.customerId"),
                @AuditDetail(key = "amount", value = "#request.amount")
        }
)
@Transactional
public OrderResponse create(CreateOrderRequest request) {
    // business code only
    return order;
}
```

The aspect resolves method parameters by name, `#result` for a normal return
value and `#exception` on the exception path. For a business failure that
returns normally, set the outcome explicitly:

```java
@Audit(
        eventType = "ORDER_REJECTED",
        outcome = AuditOutcome.FAILURE,
        errorCode = "ORDER_REJECTED",
        targetId = "#id",
        details = @AuditDetail(key = "reason", value = "#reason")
)
@Transactional
public OrderResponse reject(UUID id, String reason) {
    // business code only
    return order;
}
```

Actor resolution: `actorId` can be a SpEL expression; otherwise the
`AuditActorProvider` bean is used. The starter provides a Spring Security
provider for UUID usernames. Define your own `AuditActorProvider` for
string/numeric user ids.

Exception handling: by default an exception produces a failure event and is
rethrown. The starter records this failure in a `REQUIRES_NEW` transaction so
it survives the business rollback. Place `@Audit` on a method reached through
a Spring proxy; self-invocation inside one bean is not intercepted by Spring AOP.

Disable annotation support with `audit-proof.annotations.enabled=false`.

### Properties

| Property | Default | Meaning |
| --- | --- | --- |
| `audit-proof.enabled` | `true` | Enables core/JPA auto-configuration |
| `audit-proof.chain-id` | `default` | Chain used by the default trail, scheduler and web API |
| `audit-proof.web.enabled` | `true` | Enables the read-only HTTP API |
| `audit-proof.web.security.enabled` | `true` | Creates a secure-by-default Spring Security chain when Spring Security is present |
| `audit-proof.keys.enabled` | `false` | Enables the configured audit signer |
| `audit-proof.keys.required` | `false` | Fail startup when no `AuditSigner` is configured |
| `audit-proof.keys.provider` | `pem` | `pem`, `auto`, `env`, `keystore`, `vault`, `aws-kms` or `custom` |
| `audit-proof.keys.algorithm` | `Ed25519` | Signature algorithm id |
| `audit-proof.keys.key-id` | - | Audit key id stored in checkpoints |
| `audit-proof.keys.private-key` | - | PKCS#8 private key resource for `pem` |
| `audit-proof.keys.public-keys` | - | Public key resources keyed by key id |
| `audit-proof.keys.auto.directory` | `audit-keys` | Directory for auto-generated PEM keys |
| `audit-proof.keys.auto.rsa-key-size` | `3072` | RSA key size for PSS algorithms |
| `audit-proof.keys.env.private-key` | - | Private key PEM for `env` |
| `audit-proof.keys.env.public-key` | - | Public key PEM for `env` |
| `audit-proof.keys.keystore.path` | - | PKCS#12/JKS path for `keystore` |
| `audit-proof.keys.keystore.type` | `PKCS12` | Keystore type |
| `audit-proof.keys.keystore.password` | - | Keystore password |
| `audit-proof.keys.keystore.alias` | - | Key alias |
| `audit-proof.keys.keystore.key-password` | - | Key password, defaults to keystore password |
| `audit-proof.keys.vault.uri` | `http://127.0.0.1:8200` | Vault address |
| `audit-proof.keys.vault.mount` | `transit` | Vault Transit mount |
| `audit-proof.keys.aws-kms.region` | `us-east-1` | AWS region |
| `audit-proof.keys.aws-kms.key-id` | - | AWS KMS key id or ARN |
| `audit-proof.anchor.enabled` | `false` | Enables external checkpoint anchoring |
| `audit-proof.anchor.provider` | `filesystem` | `filesystem` or `s3` |
| `audit-proof.anchor.directory` | `audit-anchors` | Filesystem anchor directory |
| `audit-proof.anchor.s3.bucket` | - | Object Lock bucket |
| `audit-proof.anchor.s3.prefix` | `audit-proof` | Object key prefix |
| `audit-proof.anchor.s3.retention-days` | `3650` | Object Lock retention |
| `audit-proof.anchor.s3.mode` | `COMPLIANCE` | `COMPLIANCE` or `GOVERNANCE` |
| `audit-proof.annotations.enabled` | `true` | Enables `@Audit` AOP support |
| `audit-proof.checkpoints.enabled` | `false` | Enables the background checkpoint scheduler |
| `audit-proof.checkpoints.initial-delay` | `PT1M` | Delay before the first checkpoint |
| `audit-proof.checkpoints.fixed-delay` | `PT1H` | Delay between checkpoint runs |
| `audit-proof.context.trust-forwarded-headers` | `false` | Trust `X-Forwarded-For`/`X-Real-IP` only behind a trusted proxy |

Client IP is taken from the socket address by default. Enable
`audit-proof.context.trust-forwarded-headers=true` only behind a trusted
proxy; clients can spoof forwarded headers.

### Database schema and migrations

The JPA module ships a Liquibase changelog:

```text
classpath:db/audit-proof/db.changelog-master.yaml
```

For a new application, configure Liquibase to use it:

```yaml
spring:
  liquibase:
    change-log: classpath:db/audit-proof/db.changelog-master.yaml
  jpa:
    hibernate:
      ddl-auto: validate
```

If you already have a Liquibase master changelog, include the shipped file:

```yaml
databaseChangeLog:
  - include:
      file: db/audit-proof/db.changelog-master.yaml
```

The starter does not run migrations by itself. This avoids taking over the
consumer's Liquibase/Flyway setup. The demo shows a complete Liquibase setup.
For Flyway users, port the three table changesets to SQL migrations.

The starter pre-creates the configured `audit-proof.chain-id` row at startup.
If you append to additional chain IDs, create those rows before concurrent
appends or serialize their first creation.

Recommended production schema settings:

- `spring.jpa.hibernate.ddl-auto=validate`;
- grant the application user `SELECT`/`INSERT` on `audit_events` and
  `audit_checkpoints`, and `SELECT`/`INSERT`/`UPDATE` on `audit_chains`;
- do not grant `UPDATE`/`DELETE` on `audit_events` to the application role;
- back up the database and test restore + verification regularly.

## HTTP API

The API is read-only and disabled with `audit-proof.web.enabled=false`.
The default chain id comes from `audit-proof.chain-id`; an explicit `chainId`
query parameter overrides it.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/audit/events` | Paged event query |
| `GET` | `/audit/verify` | Verify chain and checkpoints |
| `GET` | `/audit/checkpoints` | List checkpoints |

Query parameters for `/audit/events`:

- `chainId` (optional)
- `eventType` (optional)
- `actorId` (optional UUID)
- `targetId` (optional UUID)
- `from`, `to` (optional ISO-8601 instants)
- `page` (default `0`), `size` (default `50`, max `500`)

Example:

```bash
curl "http://localhost:8080/audit/events?chainId=demo&page=0&size=20"
curl "http://localhost:8080/audit/verify?chainId=demo"
curl "http://localhost:8080/audit/checkpoints?chainId=demo"
```

### Securing the API

Add `spring-boot-starter-security` to the application. If no
`SecurityFilterChain` bean exists, the starter creates a secure-by-default
HTTP Basic chain: `/audit/**` and all other endpoints require authentication.
If some endpoints must stay public, define your own `SecurityFilterChain`; the
starter backs off. Disable the starter chain with
`audit-proof.web.security.enabled=false`.

If the application already defines a `SecurityFilterChain`, the starter backs
off and the application must protect `/audit/**` itself. Audit data can contain
sensitive metadata; treat read access as privileged.

### Checkpoint scheduler and anchor

Enable the scheduler when you want checkpoints inside the application:

```yaml
audit-proof:
  checkpoints:
    enabled: true
    initial-delay: PT1M
    fixed-delay: PT1H
```

The scheduler uses a daemon thread, skips empty chains, logs failures and retries on the next run.
If an `AuditCheckpointAnchor` bean exists, it is called after each checkpoint is
persisted:

```java
@Bean
AuditCheckpointAnchor auditCheckpointAnchor(S3Client s3) {
    return checkpoint -> {
        // Example: S3 Object Lock, a transparency log or an external
        // timestamping service. The checkpoint is already stored locally.
        s3.putObject(...);
    };
}
```

A failed anchor is logged; the checkpoint remains stored and can be anchored
again by an operator or a retry job. The starter does not bundle an S3/QLDB
implementation because the WORM target is deployment-specific.

When an `AuditSigner` is configured, the starter verifier requires at
least one checkpoint for a non-empty chain. This prevents an attacker from
silently deleting every checkpoint and falling back to chain-only verification.
The core `AuditVerifier` keeps chain-only verification as the default; pass
`requireCheckpoint=true` explicitly when embedding it.

### Retention

`AuditRetentionService` archives a chain prefix and prunes it only through a
signed checkpoint. It verifies the chain first, writes the archive, then
advances the retention floor; verification continues from the checkpoint.

```java
@Bean
AuditArchive auditArchive() {
    return (chainId, events, checkpoint) -> {
        // Write events + checkpoint to WORM/object storage.
    };
}
```

The starter creates `AuditRetentionService` when `AuditArchive` and `CheckpointVerifier` beans exist (the latter requires an `AuditSigner`).
Call `retentionService.prune(chainId, throughSequence)` from an admin job, not
from a request path. A checkpoint exactly at `throughSequence` is required.
The archive must be idempotent: if pruning fails after a successful archive,
the same segment can be archived again. Old checkpoints remain
signature-verifiable; their events live in the archive.

## Demo

The demo uses H2 by default:

```bash
mvn -DskipTests install
mvn -pl audit-proof-demo spring-boot:run
```

Or build and run the executable jar:

```bash
mvn -DskipTests package
java -jar audit-proof-demo/target/audit-proof-demo-0.1.0.jar
```

Write an event:

```bash
curl -X POST http://localhost:8080/demo/events \
  -H "Content-Type: application/json" \
  -d '{"eventType":"USER_REGISTERED","success":true,"details":{"email":"u***@example.com"}}'
```

Create a checkpoint and verify:

```bash
curl -X POST http://localhost:8080/demo/checkpoints
curl http://localhost:8080/demo/verify
curl http://localhost:8080/audit/events
curl -X POST "http://localhost:8080/demo/retention?throughSequence=1"
```

The demo generates an in-memory Ed25519 key on every start and logs its public
key. This is for demonstration only; restarting the demo invalidates old
checkpoints.

### PostgreSQL demo

Start PostgreSQL:

```bash
cd audit-proof-demo
docker compose up -d
```

Run the demo with the `postgres` profile:

```bash
java -jar target/audit-proof-demo-0.1.0.jar \
  --spring.profiles.active=postgres
```

The profile expects `jdbc:postgresql://localhost:15432/audit` with
`audit`/`audit` by default. The compose file maps host port `15432` to avoid a
local PostgreSQL on `5432`. Override with `AUDIT_DB_URL`, `AUDIT_DB_USER` and
`AUDIT_DB_PASSWORD`. The compose file is only for local development; change
credentials and do not expose it publicly.

## Production checklist

- Keep the private signing key outside the audit database. Use
  `audit-proof.keys.*` with a mounted secret, or configure Vault/AWS KMS.
- Enable `audit-proof.checkpoints.enabled=true` or run checkpoints from an
  external scheduler. Alert if checkpoint creation fails repeatedly.
- Implement `AuditCheckpointAnchor` for WORM storage, a transparency log or an
  external timestamping service. Anchor failures are logged but do not remove
  the local checkpoint.
- Add Spring Security and let the starter protect `/audit/**`, or define your
  own `SecurityFilterChain` and protect it there. Never expose audit data
  anonymously.
- Include `db/audit-proof/db.changelog-master.yaml` in the application's
  Liquibase setup and use `ddl-auto=validate`.
- Run verification regularly and alert on `valid=false`; preserve the result
  outside the audited database.
- Use `AuditDetailsSanitizer` for PII and never log secrets in details.
- Keep timestamps at microsecond precision. The core truncates event and
  checkpoint timestamps to microseconds before hashing/signing so values
  survive PostgreSQL/H2 persistence.
- Use one chain per tenant/security boundary and enforce tenant access in the
  application or gateway.
- Use `AuditRetentionService` with an `AuditArchive` implementation for
  retention. It requires a signed checkpoint at the prune boundary. The
  verifier still loads the retained chain into memory; for very large chains,
  verify in bounded windows.
- The retention floor is stored in the audit database. An attacker with DB
  write access could try to advance it and truncate history; anchor retention
  boundaries and checkpoint sequences in WORM/transparency storage and alert
  when the floor changes unexpectedly.
- Use database roles/triggers to make event tables append-only for the
  application user, and test backups/restores.
- Run the demo against PostgreSQL before a production rollout. The H2 tests are
  not a substitute for a real PostgreSQL smoke test.

## Architecture

```text
application
    |
    v
AuditTrail (transactional in Spring starter)
    |
    v
DefaultAuditTrail ---- AuditDetailsSanitizer
    |                  AuditContextProvider
    v
AuditEventStore (JPA)
    |  SELECT ... FOR UPDATE on audit_chains
    |  INSERT audit_events
    |  UPDATE audit_chains
    v
PostgreSQL

CheckpointService -> configurable signature -> audit_checkpoints
AuditVerifier -> hash chain + checkpoint signatures
```

The canonical event payload is a length-prefixed binary encoding. It includes
the event type, outcome, actor/target ids, request metadata, error code,
details, timestamp and previous hash. The event hash is lowercase SHA-256 hex.
Checkpoint payloads are also length-prefixed and signed with the configured algorithm; legacy payload v1 is Ed25519 and payload v2 binds the algorithm id.

## Build and test

```bash
mvn clean package
```

The build runs 90 tests: core (50), AOP (4), JPA (8, H2), web (8, MockMvc),
starter (14), and demo (6, H2 + security + retention). Every published module
attaches sources and Javadoc jars.

The demo was also smoke-tested against PostgreSQL 16 via the `postgres`
profile: append, checkpoint, verify, paged query and archive/prune retention all worked. PostgreSQL is
not part of the automated test suite; run the profile against your target
version before a production rollout.

## Current limitations

- Retention requires an `AuditArchive` implementation and a checkpoint at the
  prune boundary; there is no automatic retention policy or admin UI.
- Cloud KMS support is currently Vault Transit and AWS KMS; Azure/GCP adapters can be added via the `AuditSigner` SPI.
- S3 Object Lock and filesystem anchors are available; Azure/GCS and a read/compare CLI are not bundled.
- The verifier reads a full chain into memory.
- Liquibase migrations must be wired into the application's migration setup.
- Security is applied only when Spring Security is on the classpath; the
  starter does not ship an authentication provider.
- The demo key provider is not for production.
- PostgreSQL is covered by a manual smoke test, not by automated Testcontainers.

These are deliberate integration points; see the production checklist above.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
