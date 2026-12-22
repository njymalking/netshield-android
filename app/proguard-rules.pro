# NetShield ProGuard / R8 Rules
# Keep source line numbers for crash diagnostics while obfuscating source file name
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Room database generated classes and entities
-keep class * extends androidx.room.RoomDatabase
-keep @androidx.room.Entity class * { *; }
-keep @androidx.room.Dao interface * { *; }
-dontwarn androidx.room.paging.**

# Keep SQLite migration references intact
-keepclassmembers class com.example.data.local.NetShieldDatabase$Companion {
    androidx.room.migration.Migration MIGRATION_2_3;
}
