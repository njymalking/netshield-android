plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.21"
}

kotlin { jvmToolchain(11) }

dependencies {
    testImplementation(kotlin("test"))
    testImplementation("junit:junit:4.13.2")
}

tasks.test { useJUnit() }
