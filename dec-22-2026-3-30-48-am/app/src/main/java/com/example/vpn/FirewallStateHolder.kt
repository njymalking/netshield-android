package com.example.vpn

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

data class FirewallUiState(
    val isActive: Boolean = false,
    val totalPackets: Long = 0,
    val allowedPackets: Long = 0,
    val blockedPackets: Long = 0,
    val totalBytes: Long = 0,
    val blockedDomains: Set<String> = emptySet(),
    val blockedIps: Set<String> = emptySet(),
    val recentPackets: List<ParsedPacket> = emptyList(),
    val statusMessage: String = "جدار الحماية متوقف"
)

object FirewallStateHolder {
    private const val PREFS_NAME = "netshield_firewall"
    private const val KEY_DOMAINS = "blocked_domains"
    private const val KEY_IPS = "blocked_ips"
    private const val MAX_PACKETS = 120

    private val packetIdGen = AtomicLong(1)
    private val _state = MutableStateFlow(FirewallUiState())
    val state: StateFlow<FirewallUiState> = _state.asStateFlow()

    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        initialized = true
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val domains = prefs.getStringSet(KEY_DOMAINS, null)?.toSet()
            ?: setOf("doubleclick.net", "ads.example.com")
        val ips = prefs.getStringSet(KEY_IPS, emptySet())?.toSet() ?: emptySet()
        _state.update { it.copy(blockedDomains = domains, blockedIps = ips) }
    }

    fun setActive(active: Boolean, message: String) {
        _state.update { it.copy(isActive = active, statusMessage = message) }
    }

    fun addBlockedDomain(context: Context, raw: String): Boolean {
        val clean = raw.trim().lowercase()
            .removePrefix("https://").removePrefix("http://")
            .substringBefore("/").substringBefore(":")
        if (clean.isEmpty() || !clean.contains(".")) return false
        val updated = _state.value.blockedDomains + clean
        _state.update { it.copy(blockedDomains = updated) }
        save(context, updated, _state.value.blockedIps)
        return true
    }

    fun removeBlockedDomain(context: Context, domain: String) {
        val updated = _state.value.blockedDomains - domain
        _state.update { it.copy(blockedDomains = updated) }
        save(context, updated, _state.value.blockedIps)
    }

    fun addBlockedIp(context: Context, raw: String): Boolean {
        val clean = raw.trim()
        val ipv4Regex = Regex("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$")
        if (!ipv4Regex.matches(clean)) return false
        val updated = _state.value.blockedIps + clean
        _state.update { it.copy(blockedIps = updated) }
        save(context, _state.value.blockedDomains, updated)
        return true
    }

    fun removeBlockedIp(context: Context, ip: String) {
        val updated = _state.value.blockedIps - ip
        _state.update { it.copy(blockedIps = updated) }
        save(context, _state.value.blockedDomains, updated)
    }

    fun isDomainBlocked(domain: String): Boolean {
        val lower = domain.lowercase()
        return _state.value.blockedDomains.any { rule ->
            lower == rule || lower.endsWith(".$rule")
        }
    }

    fun isIpBlocked(ip: String): Boolean = _state.value.blockedIps.contains(ip)

    fun recordPacket(raw: RawIpv4Packet, blocked: Boolean, reason: String) {
        val entry = ParsedPacket(
            id = packetIdGen.getAndIncrement(),
            timestamp = System.currentTimeMillis(),
            protocol = PacketParser.protocolName(raw.protocolNum),
            srcIp = raw.srcIp,
            dstIp = raw.dstIp,
            srcPort = raw.srcPort,
            dstPort = raw.dstPort,
            ttl = raw.ttl,
            ihlBytes = raw.ihlBytes,
            totalLength = raw.totalLength,
            dnsQuery = raw.dnsQuery,
            blocked = blocked,
            reason = reason
        )
        _state.update { s ->
            val updatedList = (listOf(entry) + s.recentPackets).take(MAX_PACKETS)
            s.copy(
                totalPackets = s.totalPackets + 1,
                allowedPackets = s.allowedPackets + if (blocked) 0 else 1,
                blockedPackets = s.blockedPackets + if (blocked) 1 else 0,
                totalBytes = s.totalBytes + raw.totalLength,
                recentPackets = updatedList
            )
        }
    }

    fun clearLogs() {
        _state.update {
            it.copy(
                totalPackets = 0,
                allowedPackets = 0,
                blockedPackets = 0,
                totalBytes = 0,
                recentPackets = emptyList()
            )
        }
    }

    private fun save(context: Context, domains: Set<String>, ips: Set<String>) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putStringSet(KEY_DOMAINS, domains)
            putStringSet(KEY_IPS, ips)
        }
    }
}
