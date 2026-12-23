package com.example.ui.screens

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.example.data.forensics.acquisition.usb.UsbDeviceEnumerator
import com.example.data.forensics.acquisition.usb.UsbDeviceSummary
import com.example.data.forensics.acquisition.usb.UsbInventory
import com.example.data.forensics.acquisition.usb.UsbStorageCompatibility
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.delay

private data class PendingUsbPermission(
    val device: UsbDeviceSummary,
    val token: String,
    val intent: PendingIntent,
    val requestedAt: Long
)

@Composable
internal fun UsbOtgInventoryCard() {
    val context = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val enumerator = remember(context) { UsbDeviceEnumerator(context) }
    val action = remember(context) { context.packageName + ".USB_PERMISSION." + UUID.randomUUID() }
    var inventory by remember { mutableStateOf(UsbInventory(false)) }
    var pending by remember { mutableStateOf<PendingUsbPermission?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var receiverReady by remember { mutableStateOf(false) }

    fun refresh() {
        inventory = enumerator.inventory()
        val request = pending ?: return
        if (inventory.error) return
        val attached = inventory.devices.firstOrNull {
            it.deviceName == request.device.deviceName && it.deviceId == request.device.deviceId &&
                it.vendorId == request.device.vendorId && it.productId == request.device.productId
        }
        val status = when {
            attached == null -> "انفصل جهاز USB."
            attached.hasPermission -> "أذن النظام بالوصول إلى الجهاز."
            android.os.SystemClock.elapsedRealtime() - request.requestedAt > 120000L ->
                "لم يتأكد الإذن؛ أعد المحاولة عند الحاجة."
            else -> null
        }
        if (status != null) {
            request.intent.cancel()
            pending = null
            message = status
        }
    }

    DisposableEffect(context, action) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent?.action != action) return
                val request = pending ?: return
                if (intent.getStringExtra("requestToken") != request.token) return
                // Never trust a broadcast's claimed permission. Re-query UsbManager.
                refresh()
                if (pending?.token == request.token) {
                    request.intent.cancel()
                    pending = null
                    message = "لم يؤكد النظام منح الإذن؛ تحقق من الاتصال."
                }
            }
        }
        val registered = try {
            ContextCompat.registerReceiver(context, receiver, IntentFilter(action), ContextCompat.RECEIVER_NOT_EXPORTED)
            true
        } catch (_: RuntimeException) {
            message = "تعذّر تسجيل مستقبِل إذن USB."
            false
        }
        receiverReady = registered
        onDispose {
            pending?.intent?.cancel()
            pending = null
            if (registered) context.unregisterReceiver(receiver)
            receiverReady = false
        }
    }

    LaunchedEffect(owner, enumerator) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                refresh()
                delay(1500)
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth().testTag("usb_otg_inventory_card")) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("وسائط USB OTG", style = MaterialTheme.typography.titleMedium)
            Text("اكتشاف الأجهزة والأذونات فقط. لا يتم فتح الوسيط أو قراءة قطاعاته أو الكتابة إليه.",
                style = MaterialTheme.typography.bodySmall)
            Text("التوافق مبدئي حسب واصفات USB؛ لا يثبت قابلية التصوير ولا يمنع كتابة النظام على الوسيط.",
                style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { refresh() }, modifier = Modifier.fillMaxWidth().testTag("usb_refresh")) {
                Text("تحديث الأجهزة")
            }
            when {
                inventory.error -> Text("تعذّر استعراض USB؛ حاول التحديث.")
                !inventory.hostSupported -> Text("دعم USB Host غير معلن على هذا الهاتف.")
                inventory.devices.isEmpty() -> Text("لا توجد أجهزة USB متصلة حالياً.")
                else -> inventory.devices.forEach { device ->
                    HorizontalDivider()
                    Text(String.format(Locale.US, "VID %04X / PID %04X — ID %d", device.vendorId, device.productId, device.deviceId))
                    Text(when (device.compatibility) {
                        UsbStorageCompatibility.BOT_CANDIDATE -> "وسيط تخزين BOT — مرشح مبدئي"
                        UsbStorageCompatibility.UAS_ONLY -> "وسيط UAS — غير مدعوم في هذه المرحلة"
                        UsbStorageCompatibility.OTHER_STORAGE -> "وسيط تخزين بواجهة غير مدعومة"
                        UsbStorageCompatibility.NOT_STORAGE -> "جهاز غير مصنف كوسيط تخزين"
                    })
                    Text(if (device.hasPermission) "إذن USB متاح" else "إذن USB غير متاح")
                    if (device.compatibility == UsbStorageCompatibility.BOT_CANDIDATE && !device.hasPermission) {
                        OutlinedButton(
                            enabled = receiverReady && pending == null,
                            onClick = {
                                val token = UUID.randomUUID().toString()
                                val callback = PendingIntent.getBroadcast(context, 0,
                                    Intent(action).setPackage(context.packageName).putExtra("requestToken", token),
                                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT)
                                pending = PendingUsbPermission(device, token, callback, android.os.SystemClock.elapsedRealtime())
                                message = "بانتظار موافقة المستخدم على إذن USB."
                                val requested = try {
                                    enumerator.requestPermission(device, callback)
                                } catch (_: RuntimeException) { false }
                                if (!requested) {
                                    callback.cancel()
                                    pending = null
                                    message = "تعذّر طلب الإذن؛ تحقق من اتصال الجهاز."
                                }
                                refresh()
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("طلب إذن USB") }
                    }
                }
            }
            message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
