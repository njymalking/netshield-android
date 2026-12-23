pluginManagement {
  repositories {
    google {
      content {
        includeGroupByRegex("com\\.android.*")
        includeGroupByRegex("com\\.google.*")
        includeGroupByRegex("androidx.*")
      }
    }
    mavenCentral()
    gradlePluginPortal()
  }
}

plugins { id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0" }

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
