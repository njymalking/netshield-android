plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.21"
    application
}

kotlin { jvmToolchain(11) }

dependencies { implementation(project(":forensics-core")) }

application { mainClass.set("com.example.forensics.desktop.MainKt") }
