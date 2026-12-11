# Releasing audit-proof

The project is prepared for Maven Central publication with:

- Apache License 2.0;
- release version `0.1.0`;
- `sources` and `javadoc` artifacts for every module;
- Central Publishing Maven Plugin;
- GPG signing in the `release` profile.

Published coordinates:

```text
io.github.safoevdaler.audit:audit-proof-spring-boot-starter:0.1.0
io.github.safoevdaler.audit:audit-proof-core:0.1.0
io.github.safoevdaler.audit:audit-proof-aop:0.1.0
io.github.safoevdaler.audit:audit-proof-jpa:0.1.0
io.github.safoevdaler.audit:audit-proof-web:0.1.0
io.github.safoevdaler.audit:audit-proof:0.1.0
```

## 1. One-time Central setup

1. Sign in at <https://central.sonatype.com/> with the GitHub account
   `SafoevDaler`.
2. Claim the namespace `io.github.safoevdaler`. When the account is
   created through GitHub, Sonatype normally verifies this namespace
   automatically. If it is not verified, create the temporary public
   repository requested by the Portal and click **Verify Namespace**.
   Use exactly the namespace shown in the Portal; GitHub names are matched
   case-insensitively, but Maven coordinates are not.
3. The project publishes under the sub-namespace
   `io.github.safoevdaler.audit`. Namespace prefixes are inherited, so
   no separate verification is required. If the Portal rejects the
   sub-namespace, change the Maven `groupId` to the exact verified namespace
   `io.github.safoevdaler`.
4. Generate a **User Token** at <https://central.sonatype.com/usertoken>.
   It produces a username and a password. Add a `central` server to
   `~/.m2/settings.xml`:

```xml
<settings>
    <servers>
        <server>
            <id>central</id>
            <username>YOUR_CENTRAL_TOKEN_USERNAME</username>
            <password>YOUR_CENTRAL_TOKEN_PASSWORD</password>
        </server>
    </servers>
</settings>
```

Do not reuse the existing `maven-central` server in `settings.xml` if it
points to the internal Nexus. The Central Publishing plugin expects the
server id configured in `pom.xml`, which is `central`.

## 2. GitHub repository

Create an empty public repository:

```text
https://github.com/SafoevDaler/audit-proof
```

Then push the source:

```powershell
cd C:\blog\audit-proof
git init -b main
git add .
git status
git commit -m "Initial release: audit-proof 0.1.0"
git remote add origin https://github.com/SafoevDaler/audit-proof.git
git push -u origin main
```

Before committing, check that `git status` does not contain `target/`, `.idea/`,
private keys, `.env`, or a `settings.xml`.

The POM already points `<url>`, `<scm>` and `<issueManagement>` to
`https://github.com/SafoevDaler/audit-proof`.

## 3. GPG key

Maven Central requires a signature for every artifact. Create or use an
existing GPG key and publish the public part:

```powershell
$env:PATH = 'C:\Program Files\Git\usr\bin;' + $env:PATH
$env:GNUPGHOME = '/c/gnupg'

gpg --list-secret-keys --keyid-format LONG
gpg --keyserver keyserver.ubuntu.com --send-keys YOUR_KEY_ID
```

If Git for Windows is not used, install GnuPG and make sure `gpg` is on
`PATH`. The explicit ASCII `GNUPGHOME` avoids problems when the Windows user
profile contains non-ASCII characters. Create the directory first if needed:

```powershell
New-Item -ItemType Directory -Force C:\gnupg
```

Generate a key only if you do not have one:

```powershell
gpg --full-generate-key
```

Use a passphrase and keep the private key offline/backed up.

## 4. Build and verify

```bash
mvn clean verify
```

Confirm that every module has `-sources.jar` and `-javadoc.jar` in `target/`.

The `audit-proof-demo` module is an example application, not a required
consumer dependency. It sets `skipPublishing=true` for the Central Publishing
plugin, so it is built and tested but not uploaded to Central. The parent POM
and the five library modules are published together.

## 5. Sign and deploy

### Option A: local Maven

Set the key passphrase and deploy:

```powershell
$env:PATH = 'C:\Program Files\Git\usr\bin;' + $env:PATH
$env:GNUPGHOME = '/c/gnupg'
$env:MAVEN_GPG_PASSPHRASE = 'your-key-passphrase'

mvn -Prelease deploy
```

If you already ran `mvn clean verify`, you can add `-DskipTests` to avoid
running the suite twice.

The Central Publishing plugin uploads a bundle to the Central Portal. With
`autoPublish=false`, the release is not public until it is approved at
<https://central.sonatype.com/>. Open **Deployments**, validate the bundle,
and publish it.

### Option B: GitHub Actions

`.github/workflows/release.yml` runs the same deployment from GitHub Actions.
Add these repository secrets:

| Secret | Value |
| --- | --- |
| `MAVEN_CENTRAL_USERNAME` | Central Portal user-token username |
| `MAVEN_CENTRAL_PASSWORD` | Central Portal user-token password |
| `MAVEN_GPG_PRIVATE_KEY` | ASCII-armored private GPG key |
| `MAVEN_GPG_PASSPHRASE` | GPG key passphrase |

Export the private key in ASCII armor:

```bash
gpg --armor --export-secret-keys YOUR_KEY_ID
```

Then run **Actions → release → Run workflow** and enter the version from the
POM. The workflow checks the version, imports the key, and deploys. The
release still requires manual approval in the Central Portal.

## 6. Verify publication

After approval:

```bash
mvn dependency:get \
  -Dartifact=io.github.safoevdaler.audit:audit-proof-spring-boot-starter:0.1.0
```

Consumers can then use:

```xml
<dependency>
    <groupId>io.github.safoevdaler.audit</groupId>
    <artifactId>audit-proof-spring-boot-starter</artifactId>
    <version>0.1.0</version>
</dependency>
```

## Important

- Never commit a private GPG key, Central token, or `settings.xml`.
- Central rejects duplicate coordinates. A published `0.1.0` cannot be
  overwritten; use `0.1.1` for the next release.
- The parent POM and all library modules must be published together. Do not
  publish only the starter.
- For internal distribution, GitHub Packages is an alternative to Maven
  Central, but consumers need a GitHub token even for reads.
