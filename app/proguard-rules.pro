# Minimal R8 diagnostics: keep line numbers while hiding source file names.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Avoid broad keep rules; AndroidX/Compose consumer rules are applied automatically.
