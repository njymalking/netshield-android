package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.example.MainActivity
import com.example.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class NetShieldVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loopJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        FirewallStateHolder.init(this)
        if (intent?.action == ACTION_STOP) {
            stopFirewall()
            return START_NOT_STICKY
        }
        startFirewall()
        return START_STICKY
    }

    private fun startFirewall() {
        createNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }

        try {
            val builder = Builder()
                .setSession("NetShield Local Firewall")
                .setMtu(1500)
                .addAddress(VPN_CLIENT_IP, 32)
                // Route only our local DNS resolver IP so all normal internet keeps flowing fast
                .addDnsServer(VIRTUAL_DNS_IP)
                .addRoute(VIRTUAL_DNS_IP, 32)

            // Also route user-blocked IPv4 addresses into our TUN sinkhole so they are actively dropped
            FirewallStateHolder.state.value.blockedIps.forEach { ip ->
                runCatching { builder.addRoute(ip, 32) }
            }

            vpnInterface?.close()
            vpnInterface = builder.establish()

            if (vpnInterface == null) {
                FirewallStateHolder.setActive(false, "تعذّر تفعيل واجهة VPN.")
                stopSelf()
                return
            }

            FirewallStateHolder.setActive(true, "جدار الحماية المحلي ومحلل الحزم نشطان")
            loopJob?.cancel()
            loopJob = serviceScope.launch { runPacketLoop(vpnInterface!!) }
        } catch (e: Exception) {
            FirewallStateHolder.setActive(false, "تعذّر التشغيل: ${e.localizedMessage ?: "خطأ غير معروف"}")
            stopSelf()
        }
    }

    private suspend fun runPacketLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        val writeLock = Any()

        while (serviceScope.isActive) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (readLen <= 0) continue

            val rawPacket = PacketParser.parseIpv4(buffer, readLen) ?: continue

            // Case 1: Blocked IPv4 sinkhole route -> actively drop and log!
            if (FirewallStateHolder.isIpBlocked(rawPacket.dstIp)) {
                FirewallStateHolder.recordPacket(rawPacket, blocked = true, reason = "عنوان IP محظور")
                continue
            }

            // Case 2: Outbound DNS query routed to virtual DNS IP
            if (rawPacket.protocolNum == 17 && rawPacket.dstPort == 53 && rawPacket.payloadLength >= 12) {
                val queryBytes = buffer.copyOfRange(
                    rawPacket.payloadOffset,
                    rawPacket.payloadOffset + rawPacket.payloadLength
                )
                val qname = rawPacket.dnsQuery

                if (qname != null && FirewallStateHolder.isDomainBlocked(qname)) {
                    FirewallStateHolder.recordPacket(rawPacket, blocked = true, reason = "نطاق محظور (NXDOMAIN)")
                    val nxPayload = PacketParser.buildDnsNxDomainPayload(queryBytes, queryBytes.size)
                    if (nxPayload != null) {
                        val respBytes = PacketParser.buildIpv4UdpResponse(rawPacket, nxPayload)
                        synchronized(writeLock) {
                            runCatching { output.write(respBytes) }
                        }
                    }
                    continue
                }

                // Allowed DNS query -> forward upstream using protected UDP socket
                FirewallStateHolder.recordPacket(rawPacket, blocked = false, reason = "مسموح • تم التوجيه إلى DNS")
                serviceScope.launch {
                    val upstreamResp = forwardDnsQuery(queryBytes)
                    if (upstreamResp != null) {
                        val respBytes = PacketParser.buildIpv4UdpResponse(rawPacket, upstreamResp)
                        synchronized(writeLock) {
                            runCatching { output.write(respBytes) }
                        }
                    }
                }
            } else {
                // Other captured routed packets (logged for inspection)
                FirewallStateHolder.recordPacket(rawPacket, blocked = false, reason = "حزمة مرصودة")
            }
        }
    }

    private fun forwardDnsQuery(queryBytes: ByteArray): ByteArray? {
        return try {
            DatagramSocket().use { socket ->
                if (!protect(socket)) return null
                socket.soTimeout = 3000
                val upstreamAddr = InetAddress.getByName(UPSTREAM_DNS_IP)
                socket.send(DatagramPacket(queryBytes, queryBytes.size, upstreamAddr, 53))
                val respBuf = ByteArray(4096)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                respBuf.copyOf(respPacket.length)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun stopFirewall() {
        loopJob?.cancel()
        loopJob = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        FirewallStateHolder.setActive(false, "جدار الحماية متوقف")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopFirewall()
        super.onRevoke()
    }

    override fun onDestroy() {
        loopJob?.cancel()
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        serviceScope.cancel()
        FirewallStateHolder.setActive(false, "جدار الحماية متوقف")
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "جدار الحماية المحلي",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle(getString(R.string.app_name))
            .setContentText("جدار الحماية المحلي ومحلل الحزم نشطان")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.example.vpn.START"
        const val ACTION_STOP = "com.example.vpn.STOP"
        private const val CHANNEL_ID = "netshield_firewall_channel"
        private const val NOTIF_ID = 1042
        private const val VPN_CLIENT_IP = "10.215.173.1"
        private const val VIRTUAL_DNS_IP = "10.215.173.2"
        private const val UPSTREAM_DNS_IP = "1.1.1.1"
    }
}
