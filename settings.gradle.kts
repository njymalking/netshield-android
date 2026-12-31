pluginManagement {
  repositories {
    google {
      content {
        includeGroupByRegex("com\\.android.*")
        includeGroupByRegex("com\\.google.*")
        includeGroupByRegex("androidx.*")
      }
    }
    // Match dependency repositories during a bounded CI recovery attempt.
    if (providers.gradleProperty("netshieldCentralMirror").orNull == "true") {
      maven {
        name = "GoogleHostedMavenCentral"
        url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
      }
    } else {
      mavenCentral()
    }
    gradlePluginPortal()
  }
}

// The build uses an installed JDK (CI explicitly provisions Temurin 21).
// No remote Java toolchain resolver plugin is required.

dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    google()
    // Explicit CI fallback to Google's documented Maven Central mirror.
    // A separate resolution attempt is needed: Gradle does not reliably fall
    // through to another repository after a server error or rate limit.
    if (providers.gradleProperty("netshieldCentralMirror").orNull == "true") {
      maven {
        name = "GoogleHostedMavenCentral"
        url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
      }
    } else {
      mavenCentral()
    }
  }
}

rootProject.name = "NetShield"

include(":app")
