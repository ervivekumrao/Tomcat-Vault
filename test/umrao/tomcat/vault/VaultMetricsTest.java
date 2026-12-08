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
import umrao.tomcat.vault.metrics.VaultMetrics;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VaultMetricsTest {

    @Test
    void testMetricsAccessors() {
        long decryptions = VaultMetrics.getDecryptionCount();
        long hits = VaultMetrics.getKeyCacheHits();
        long misses = VaultMetrics.getKeyCacheMisses();
        double ratio = VaultMetrics.getKeyCacheHitRatio();

        assertTrue(decryptions >= 0);
        assertTrue(hits >= 0);
        assertTrue(misses >= 0);
        assertTrue(ratio >= 0.0 && ratio <= 1.0);
    }

    @Test
    void testBindToMicrometerNullHandling() {
        assertFalse(VaultMetrics.bindToMicrometer(null));
    }
}
