/*
 * Copyright 2024-2026 the original author or authors.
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

plugins {
    java
    jacoco
    `maven-publish`
}

group = "com.github.ervivekumrao"
version = "2.0.0"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
    withSourcesJar()
    withJavadocJar()
}

repositories {
    mavenCentral()
}

sourceSets {
    main {
        java {
            setSrcDirs(listOf("src"))
        }
        resources {
            setSrcDirs(listOf("src"))
            exclude("**/*.java")
        }
    }
    test {
        java {
            setSrcDirs(listOf("test"))
        }
    }
}

dependencies {
    compileOnly(libs.tomcat.dbcp) {
        exclude(group = "org.apache.tomcat", module = "tomcat-juli")
    }
    compileOnly(libs.tomcat.jdbc) {
        exclude(group = "org.apache.tomcat", module = "tomcat-juli")
    }
    compileOnly(libs.tomcat.juli)
    compileOnly(libs.tomcat.catalina)
    compileOnly(libs.hikaricp)

    testImplementation(libs.tomcat.dbcp) {
        exclude(group = "org.apache.tomcat", module = "tomcat-juli")
    }
    testImplementation(libs.tomcat.jdbc) {
        exclude(group = "org.apache.tomcat", module = "tomcat-juli")
    }
    testImplementation(libs.tomcat.juli)
    testImplementation(libs.tomcat.catalina)
    testImplementation(libs.hikaricp)
    testImplementation(libs.slf4j.simple)
    testImplementation(libs.h2)
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<JavaCompile> {
    options.release.set(17)
    options.encoding = "UTF-8"
}

tasks.withType<Javadoc> {
    options {
        (this as StandardJavadocDocletOptions).apply {
            encoding = "UTF-8"
            addStringOption("Xdoclint:none", "-quiet")
        }
    }
}

tasks.withType<Jar> {
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}

tasks.jar {
    manifest {
        attributes(
            "Manifest-Version" to "1.0",
            "Main-Class" to "umrao.tomcat.vault.cli.TomcatVaultCLI",
            "Implementation-Title" to "Tomcat Vault",
            "Implementation-Version" to project.version
        )
    }
    archiveBaseName.set("tomcat-vault")
}

tasks.test {
    dependsOn(tasks.jar)
    useJUnitPlatform()
    jvmArgs(
        "-XX:ErrorFile=${rootProject.projectDir}/logs/hs_err_pid%p.log",
        "-XX:ReplayDataFile=${rootProject.projectDir}/logs/replay_pid%p.log"
    )
    testLogging {
        events("passed", "skipped", "failed")
    }
    finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
        csv.required.set(true)
    }
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            artifactId = "tomcat-vault"
            pom {
                name.set("Tomcat Vault")
                description.set("Enterprise-grade connection pool credential encryption for Apache Tomcat.")
                url.set("https://github.com/ervivekumrao/TomcatVault")
                licenses {
                    license {
                        name.set("The Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("ervivekumrao")
                        name.set("Vivek Umrao")
                    }
                }
            }
        }
    }
}
