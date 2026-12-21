plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

kotlin { jvmToolchain(11) }

dependencies { implementation(project(":forensics-core")) }

application { mainClass.set("com.example.forensics.desktop.MainKt") }
