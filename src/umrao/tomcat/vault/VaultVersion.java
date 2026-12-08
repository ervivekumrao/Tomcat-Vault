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

/**
 * Utility class providing version information and build metadata for Tomcat Vault.
 * @author Vivek Umrao
 */
public final class VaultVersion {

    private static final String VERSION = "2.0.0";
    private static final String TITLE = "Tomcat Vault";

    private VaultVersion() {
        // Utility class
    }

    /**
     * Returns the current version string of Tomcat Vault.
     * @return Version string (e.g., "2.0.0").
     */
    public static String getVersion() {
        return VERSION;
    }

    /**
     * Returns the title of Tomcat Vault.
     * @return Title string.
     */
    public static String getTitle() {
        return TITLE;
    }

    /**
     * Returns full formatted display string.
     * @return Display title and version string.
     */
    public static String getDisplayVersion() {
        return TITLE + " v" + VERSION;
    }
}
