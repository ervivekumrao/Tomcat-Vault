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
import umrao.tomcat.vault.cli.TomcatVaultCLI;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TomcatVaultCLIWizardTest {

    @Test
    void testWizardExecution() {
        int exitCode = TomcatVaultCLI.execute("--wizard", "-k", "TestWizardMasterKey123");
        assertEquals(0, exitCode, "Wizard execution must return exit code 0");
    }
}
