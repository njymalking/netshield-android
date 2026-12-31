package com.example.data.forensics.acquisition

import java.io.File

/** Resolve only the trusted framework-provided filesDir alias, not arbitrary session paths. */
internal object PrivateSessionPaths {
    fun root(filesDir: File, name: String): File {
        require(name == "logical_v2" || name == "usb_lab_images")
        val base = filesDir.canonicalFile
        val root = File(base, name)
        require(root.canonicalFile == root.absoluteFile) { "SESSION_ROOT_PATH_INVALID" }
        return root
    }
}
