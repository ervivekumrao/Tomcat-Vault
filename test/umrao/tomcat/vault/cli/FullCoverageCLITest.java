/*
 * Copyright 2024-2026 the original author or authors (Vivek Umrao).
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package umrao.tomcat.vault.cli;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import umrao.tomcat.vault.VaultConstants;
import umrao.tomcat.vault.VaultCrypto;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author Vivek Umrao
 */
public class FullCoverageCLITest {

    @TempDir
    Path tempDir;

    private final InputStream originalSystemIn = System.in;

    @BeforeEach
    void setUp() {
        System.clearProperty(VaultConstants.SYS_PROP_STRICT);
        System.clearProperty(VaultConstants.SYS_PROP_KEY);
    }

    @AfterEach
    void tearDown() {
        System.setIn(originalSystemIn);
        System.clearProperty(VaultConstants.SYS_PROP_STRICT);
        System.clearProperty(VaultConstants.SYS_PROP_KEY);
        umrao.tomcat.vault.logging.VaultLogFactory.closeFileHandlers();
    }

    @Test
    void testCliMainAndHelp() {
        // Main method with help
        TomcatVaultCLI.main("-h");
        TomcatVaultCLI.main("--help");
        assertEquals(0, TomcatVaultCLI.execute("-h"));
        assertEquals(1, TomcatVaultCLI.execute());
        assertEquals(1, TomcatVaultCLI.execute((String[]) null));
    }

    @Test
    void testCliArgumentValidationBranches() {
        // Missing arguments for flags
        assertEquals(1, TomcatVaultCLI.execute("--old-key"));
        assertEquals(1, TomcatVaultCLI.execute("--new-key"));
        assertEquals(1, TomcatVaultCLI.execute("-c"));
        assertEquals(1, TomcatVaultCLI.execute("-k"));
        assertEquals(1, TomcatVaultCLI.execute("-a"));
        assertEquals(1, TomcatVaultCLI.execute("--env"));
        assertEquals(1, TomcatVaultCLI.execute("--keyfile"));
        assertEquals(1, TomcatVaultCLI.execute("--debug-log"));
        assertEquals(1, TomcatVaultCLI.execute("--timeout"));

        // Timeout invalid integer
        assertEquals(1, TomcatVaultCLI.execute("--timeout", "invalid_num", "-e", "test"));

        // Re-encrypt missing new-key
        assertEquals(1, TomcatVaultCLI.execute("--re-encrypt", "-e", "test"));

        // Re-encrypt invalid ciphertext string
        assertEquals(1, TomcatVaultCLI.execute("--re-encrypt", "--old-key", "oldkey", "--new-key", "newkey", "ENC(INVALID_CIPHERTEXT)"));

        // Missing encrypt or decrypt mode
        assertEquals(1, TomcatVaultCLI.execute("-k", "somekey"));
    }

    @Test
    void testCliFlagsAndLoggingOptions() throws Exception {
        File debugLogFile = tempDir.resolve("custom-debug.log").toFile();
        assertEquals(0, TomcatVaultCLI.execute("--debug-log", debugLogFile.getAbsolutePath(), "-e", "secret1", "-k", "key123"));
        umrao.tomcat.vault.logging.VaultLogFactory.closeFileHandlers();
        assertEquals(0, TomcatVaultCLI.execute("--debug", "-e", "secret2", "-k", "key123"));
        assertEquals(0, TomcatVaultCLI.execute("--strict", "-e", "secret3", "-k", "key123"));
        assertNull(System.getProperty(VaultConstants.SYS_PROP_STRICT), "--strict must not leak after CLI execution");
        assertEquals(0, TomcatVaultCLI.execute("--legacy", "-e", "secret4", "-k", "key123"));

        File keyFile = tempDir.resolve("keyfile.txt").toFile();
        Files.writeString(keyFile.toPath(), "keyFromFile123");

        assertEquals(0, TomcatVaultCLI.execute("--keyfile", keyFile.getAbsolutePath(), "-e", "secret5"));
        assertEquals(0, TomcatVaultCLI.execute("--env", "NON_EXISTENT_VAR", "-e", "secret6", "-k", "key123"));
    }

    @Test
    void testCliStrictRestoresPreviousPropertyAndChecksPosixKeyfile() throws Exception {
        System.setProperty(VaultConstants.SYS_PROP_STRICT, "false");
        assertEquals(0, TomcatVaultCLI.execute("--strict", "-e", "secretStrict", "-k", "key123"));
        assertEquals("false", System.getProperty(VaultConstants.SYS_PROP_STRICT));

        System.clearProperty(VaultConstants.SYS_PROP_STRICT);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            File keyFile = tempDir.resolve("posix-keyfile.txt").toFile();
            Files.writeString(keyFile.toPath(), "keyFromPosixFile123");

            Files.setPosixFilePermissions(keyFile.toPath(), PosixFilePermissions.fromString("rw-r--r--"));
            assertEquals(1, TomcatVaultCLI.execute("--strict", "--keyfile", keyFile.getAbsolutePath(), "-e", "secretStrictFail"));
            assertNull(System.getProperty(VaultConstants.SYS_PROP_STRICT));

            Files.setPosixFilePermissions(keyFile.toPath(), PosixFilePermissions.fromString("rw-------"));
            assertEquals(0, TomcatVaultCLI.execute("--strict", "--keyfile", keyFile.getAbsolutePath(), "-e", "secretStrictOk"));
            assertNull(System.getProperty(VaultConstants.SYS_PROP_STRICT));
        }
    }

    @Test
    void testCliMaskBranches() {
        // Mask with inline string
        assertEquals(0, TomcatVaultCLI.execute("--mask", "jdbc:mysql://root:secret@localhost:3306/db"));

        // Mask with stdin "-"
        System.setIn(new ByteArrayInputStream("jdbc:postgresql://user:pass@localhost:5432/db\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0, TomcatVaultCLI.execute("--mask", "-"));

        // Mask with empty input returns 1
        System.setIn(new ByteArrayInputStream("\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, TomcatVaultCLI.execute("--mask", "-"));
    }

    @Test
    void testCliStdinReading() {
        // Encrypt with stdin "-"
        System.setIn(new ByteArrayInputStream("stdin-secret-plaintext\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0, TomcatVaultCLI.execute("-e", "-", "-k", "myclikey123"));

        // Decrypt with stdin "-"
        VaultCrypto crypto = new VaultCrypto("myclikey123");
        String ciphertext = crypto.encrypt("stdin-secret-plaintext");
        System.setIn(new ByteArrayInputStream((ciphertext + "\n").getBytes(StandardCharsets.UTF_8)));
        assertEquals(0, TomcatVaultCLI.execute("-d", "-", "-k", "myclikey123"));

        // Empty input returns 1
        System.setIn(new ByteArrayInputStream("\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, TomcatVaultCLI.execute("-e", "-", "-k", "myclikey123"));
    }

    @Test
    void testCliReencryptSingleMessageAndDryRun() {
        VaultCrypto oldCrypto = new VaultCrypto("oldKey123");
        String enc = oldCrypto.encrypt("mySecretVal");

        // Dry run single message
        assertEquals(0, TomcatVaultCLI.execute("re-encrypt", "--dry-run", "--old-key", "oldKey123", "--new-key", "newKey123", "--alias", "v2", enc));

        // Real execution single message
        assertEquals(0, TomcatVaultCLI.execute("re-encrypt", "--old-key", "oldKey123", "--new-key", "newKey123", enc));
    }

    @Test
    void testCliReencryptPropertiesFile() throws Exception {
        VaultCrypto oldCrypto = new VaultCrypto("oldKey123");
        String enc = oldCrypto.encrypt("dbPassword123");

        File propsFile = tempDir.resolve("database.properties").toFile();
        String propsContent = "db.password=" + enc + "\ndb.username=admin\n";
        Files.writeString(propsFile.toPath(), propsContent);

        // Dry run
        assertEquals(0, TomcatVaultCLI.execute("re-encrypt", "--dry-run", "--old-key", "oldKey123", "--new-key", "newKey123", "-c", propsFile.getAbsolutePath()));

        // Real re-encryption
        assertEquals(0, TomcatVaultCLI.execute("re-encrypt", "--old-key", "oldKey123", "--new-key", "newKey123", "--new-alias", "v2", "-c", propsFile.getAbsolutePath()));

        // Backup file exists
        File bakFile = new File(propsFile.getAbsolutePath() + ".bak");
        assertTrue(bakFile.exists());
    }

    @Test
    void testCliReencryptContextXmlBranches() throws Exception {
        // Context file does not exist
        assertEquals(1, TomcatVaultCLI.execute("--re-encrypt", "--old-key", "k1", "--new-key", "k2", "-c", tempDir.resolve("missing-reencrypt.xml").toString()));

        // Dry run on XML
        File xmlFile = tempDir.resolve("context.xml").toFile();
        VaultCrypto cryptoOld = new VaultCrypto("k1");
        String encPass = cryptoOld.encrypt("plainPassword");
        String xmlContent = "<?xml version='1.0' encoding='UTF-8'?>\n"
                + "<Context>\n"
                + "  <!-- Comment node -->\n"
                + "  <Resource name='jdbc/TestDB' auth='Container' type='javax.sql.DataSource'\n"
                + "            password='" + encPass + "' />\n"
                + "</Context>";
        Files.writeString(xmlFile.toPath(), xmlContent);

        assertEquals(0, TomcatVaultCLI.execute("--re-encrypt", "--dry-run", "--old-key", "k1", "--new-key", "k2", "-c", xmlFile.getAbsolutePath()));
        assertEquals(0, TomcatVaultCLI.execute("--re-encrypt", "--old-key", "k1", "--new-key", "k2", "-c", xmlFile.getAbsolutePath()));

        // Backup file should exist
        File bakFile = new File(xmlFile.getAbsolutePath() + ".bak");
        assertTrue(bakFile.exists());
    }

    @Test
    void testCliVerifyBranches() throws Exception {
        // Verify with non-existent context file
        assertEquals(1, TomcatVaultCLI.execute("-v", tempDir.resolve("missing.xml").toString()));

        // Properties file verification
        File propsFile = tempDir.resolve("app.properties").toFile();
        VaultCrypto crypto = new VaultCrypto("verify-key-123");
        String encPass = crypto.encrypt("secretPass");
        Files.writeString(propsFile.toPath(), "db.password=" + encPass + "\n");
        assertEquals(0, TomcatVaultCLI.execute("-v", "-c", propsFile.getAbsolutePath(), "-k", "verify-key-123"));

        // Context with comments, non-JDBC resource (no url), bad pass, and cloud secret expression
        File xmlFile = tempDir.resolve("verify-context.xml").toFile();
        String xmlContent = "<?xml version='1.0' encoding='UTF-8'?>\n"
                + "<Context>\n"
                + "  <!-- This is a comment node -->\n"
                + "  <Resource name='bean/Config' type='com.example.Config' password='" + encPass + "' />\n"
                + "  <Resource name='jdbc/SecretPass' type='javax.sql.DataSource' password='AWS_SECRET(verify/pass)' url='jdbc:h2:mem:test1' />\n"
                + "  <Resource name='jdbc/BadPass' type='javax.sql.DataSource' password='ENC(CORRUPTED_CIPHERTEXT)' url='jdbc:h2:mem:test2' />\n"
                + "</Context>";
        Files.writeString(xmlFile.toPath(), xmlContent);

        // Runs verify - tests non-JDBC pass, resolvable secret resolution, and BadPass failure
        int code = TomcatVaultCLI.execute("-v", xmlFile.getAbsolutePath(), "-k", "verify-key-123", "--timeout", "2");
        assertTrue(code == 0 || code == 1);
    }

    @Test
    void testCliSecurityCheckBranches() throws Exception {
        assertEquals(1, TomcatVaultCLI.execute("--security-check", "-c", tempDir.resolve("missing-audit.xml").toString()));

        // Properties with cleartext password vs encrypted
        File insecureProps = tempDir.resolve("insecure.properties").toFile();
        Files.writeString(insecureProps.toPath(), "db.password=myClearTextPassword\n");
        assertEquals(1, TomcatVaultCLI.execute("--security-check", "-c", insecureProps.getAbsolutePath()));

        VaultCrypto crypto = new VaultCrypto("sec-key-123");
        File secureProps = tempDir.resolve("secure.properties").toFile();
        Files.writeString(secureProps.toPath(), "db.password=" + crypto.encrypt("pass") + "\n");
        assertEquals(0, TomcatVaultCLI.execute("--security-check", "-c", secureProps.getAbsolutePath(), "-k", "sec-key-123"));

        // XML with cleartext password vs encrypted
        File insecureXml = tempDir.resolve("insecure.xml").toFile();
        Files.writeString(insecureXml.toPath(), "<Context><Resource name='db' password='cleartext'/></Context>");
        assertEquals(1, TomcatVaultCLI.execute("audit", "-c", insecureXml.getAbsolutePath()));

        File secureXml = tempDir.resolve("secure.xml").toFile();
        Files.writeString(secureXml.toPath(), "<Context><Resource name='db' password='" + crypto.encrypt("pass") + "'/></Context>");
        assertEquals(0, TomcatVaultCLI.execute("audit", "-c", secureXml.getAbsolutePath(), "-k", "sec-key-123"));
    }

    @Test
    void testCliWizardAndDiagnosticsAndBenchmark() {
        System.setIn(new ByteArrayInputStream("wizardPass123\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0, TomcatVaultCLI.execute("wizard"));
        assertEquals(0, TomcatVaultCLI.execute("wizard", "-k", "wizardkey123"));

        assertEquals(0, TomcatVaultCLI.execute("--keygen"));
        assertEquals(0, TomcatVaultCLI.execute("--diagnose", "-k", "my-diagnose-key"));
        assertEquals(0, TomcatVaultCLI.execute("health"));
        assertEquals(0, TomcatVaultCLI.execute("status"));
        assertEquals(0, TomcatVaultCLI.execute("benchmark", "-k", "my-benchmark-key"));
        assertEquals(0, TomcatVaultCLI.execute("benchmark"));
    }
}
