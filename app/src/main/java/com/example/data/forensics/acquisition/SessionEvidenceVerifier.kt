package com.example.data.forensics.acquisition

import android.content.Context
import com.example.data.forensics.acquisition.logical.LogicalSessionLibrary
import com.example.data.forensics.acquisition.usb.UsbImageLibrary
import java.io.File

internal object SessionEvidenceVerifier {
    fun exists(context: Context, ref: SessionEvidenceRef): Boolean {
        val root = if (ref.kind == SessionKind.LOGICAL) "logical_v2" else "usb_lab_images"
        return File(File(File(context.filesDir, root), ref.id), "manifest.json").isFile
    }

    fun inspect(context: Context, ref: SessionEvidenceRef, checkActive: () -> Unit): VerifiedSessionManifest =
        when (ref.kind) {
            SessionKind.LOGICAL -> LogicalSessionLibrary(context).verifiedManifest(ref.id, checkActive)
            SessionKind.USB -> UsbImageLibrary(context).verifiedManifest(ref.id, checkActive)
        }
}
