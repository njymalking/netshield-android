package com.example.ui.screens

import android.content.Context
import android.hardware.usb.UsbManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.ExternalUsbInventory

@Composable
fun ExternalAcquisitionScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val manager = remember(context) { context.getSystemService(Context.USB_SERVICE) as UsbManager }
    var devices by remember { mutableStateOf(emptyList<ExternalUsbInventory.Candidate>()) }
    var scanned by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    Column(modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("الاستحواذ الجنائي الخارجي", style = MaterialTheme.typography.titleLarge)
        Text("استخدم أجهزة اختبار مصرح بها فقط. الاتصال بجهاز حي قد يغير حالته؛ لا يوجد مانع كتابة عتادي.")
        Button(onClick = {
            error = ""
            devices = emptyList()
            runCatching { ExternalUsbInventory.scan(manager) }
                .onSuccess { devices = it; scanned = true }
                .onFailure { error = it.message ?: "تعذر اكتشاف الأجهزة" }
        }) { Text("تحديث قائمة أجهزة USB") }
        if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
        if (scanned && devices.isEmpty() && error.isBlank()) Text("لا توجد أجهزة USB مكتشفة")
        devices.forEach { device ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(device.deviceName)
                    Text("VID: %04X | PID: %04X".format(device.vendorId, device.productId))
                    Text("إذن USB: " + if (device.permissionGranted) "متاح" else "غير متاح")
                    Text("MTP/PTP: " + if (device.possibleMtp) "واجهة محتملة" else "غير مكتشفة")
                    Text("ADB: " + if (device.possibleAdb) "واجهة محتملة" else "غير مكتشفة")
                    Text("Mass Storage: " + if (device.massStorage) "مكتشفة" else "غير مكتشفة")
                }
            }
        }
        Text("هذه الشاشة للاكتشاف فقط؛ لا تثبت هوية نظام التشغيل ولا تبدأ استخراج البيانات.")
    }
}
