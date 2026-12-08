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
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TomcatVaultCLISecurityCheckTest {

    @Test
    void testCLISecurityCheckUnencryptedCredentialFailure(@TempDir Path tempDir) throws Exception {
        File contextXml = tempDir.resolve("context.xml").toFile();
        String xmlContent = "<Context>\n" +
                "  <Resource name=\"jdbc/InsecureDB\" auth=\"Container\" type=\"javax.sql.DataSource\"\n" +
                "            driverClassName=\"org.h2.Driver\" url=\"jdbc:h2:mem:test\"\n" +
                "            username=\"sa\" password=\"ClearTextPassword123\" />\n" +
                "</Context>";
        Files.writeString(contextXml.toPath(), xmlContent);

        int exitCode = TomcatVaultCLI.execute("--security-check", "-c", contextXml.getAbsolutePath());
        assertEquals(1, exitCode, "Security check must fail when cleartext password is detected");
    }

    @Test
    void testCLISecurityCheckEncryptedCredentialSuccess(@TempDir Path tempDir) throws Exception {
        VaultCrypto crypto = new VaultCrypto("TestKey789");
        String encryptedPass = crypto.encrypt("Secret123");

        File contextXml = tempDir.resolve("context.xml").toFile();
        String xmlContent = "<Context>\n" +
                "  <Resource name=\"jdbc/SecureDB\" auth=\"Container\" type=\"javax.sql.DataSource\"\n" +
                "            driverClassName=\"org.h2.Driver\" url=\"jdbc:h2:mem:test\"\n" +
                "            username=\"sa\" password=\"" + encryptedPass + "\" />\n" +
                "</Context>";
        Files.writeString(contextXml.toPath(), xmlContent);

        int exitCode = TomcatVaultCLI.execute("--security-check", "-c", contextXml.getAbsolutePath(), "-k", "TestKey789");
        assertEquals(0, exitCode, "Security check must pass when password is encrypted");
    }
}
