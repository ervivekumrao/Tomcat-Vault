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

package umrao.tomcat.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import umrao.tomcat.vault.cli.TomcatVaultCLI;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class CliDryRunAndPropertiesTest {

    @TempDir
    Path tempDir;

    @Test
    void testCliReencryptDryRunSingleMessage() {
        VaultCrypto cryptoOld = new VaultCrypto("oldSecretKey123");
        String encrypted = cryptoOld.encrypt("myDatabasePassword");

        int code = TomcatVaultCLI.execute(
                "--re-encrypt",
                "--dry-run",
                "--old-key", "oldSecretKey123",
                "--new-key", "newSecretKey456",
                encrypted
        );
        assertEquals(0, code);
    }

    @Test
    void testCliPropertiesFileVerificationAndReencryption() throws Exception {
        VaultCrypto cryptoOld = new VaultCrypto("oldKey789");
        String encPass = cryptoOld.encrypt("secretDbPass123");

        Path propsFile = tempDir.resolve("application.properties");
        Properties initialProps = new Properties();
        initialProps.setProperty("spring.datasource.password", encPass);
        initialProps.setProperty("spring.datasource.username", "sa");
        try (FileOutputStream os = new FileOutputStream(propsFile.toFile())) {
            initialProps.store(os, "Test properties");
        }

        // Verify properties file
        int verifyCode = TomcatVaultCLI.execute("-v", "-c", propsFile.toString(), "-k", "oldKey789");
        assertEquals(0, verifyCode);

        // Re-encrypt dry run (should not modify file)
        int dryRunCode = TomcatVaultCLI.execute(
                "--re-encrypt",
                "--dry-run",
                "--old-key", "oldKey789",
                "--new-key", "newKey999",
                "-c", propsFile.toString()
        );
        assertEquals(0, dryRunCode);
        assertFalse(new File(propsFile + ".bak").exists());

        // Actual re-encrypt
        int reencryptCode = TomcatVaultCLI.execute(
                "--re-encrypt",
                "--old-key", "oldKey789",
                "--new-key", "newKey999",
                "-c", propsFile.toString()
        );
        assertEquals(0, reencryptCode);
        assertTrue(new File(propsFile + ".bak").exists());

        // Verify with new key
        Properties reencryptedProps = new Properties();
        try (FileInputStream is = new FileInputStream(propsFile.toFile())) {
            reencryptedProps.load(is);
        }
        String newEncryptedPass = reencryptedProps.getProperty("spring.datasource.password");
        VaultCrypto cryptoNew = new VaultCrypto("newKey999");
        assertEquals("secretDbPass123", cryptoNew.decrypt(newEncryptedPass));
    }

    @Test
    void testCliXmlDryRun() throws Exception {
        VaultCrypto cryptoOld = new VaultCrypto("oldXmlKey");
        String encPass = cryptoOld.encrypt("myXmlPass");

        Path xmlFile = tempDir.resolve("context.xml");
        String xmlContent = "<Context><Resource name=\"jdbc/Test\" password=\"" + encPass + "\" /></Context>";
        Files.writeString(xmlFile, xmlContent);

        int code = TomcatVaultCLI.execute(
                "--re-encrypt",
                "--dry-run",
                "--old-key", "oldXmlKey",
                "--new-key", "newXmlKey",
                "-c", xmlFile.toString()
        );
        assertEquals(0, code);

        // Content should remain untouched
        assertEquals(xmlContent, Files.readString(xmlFile));
        assertFalse(new File(xmlFile + ".bak").exists());
    }
}
