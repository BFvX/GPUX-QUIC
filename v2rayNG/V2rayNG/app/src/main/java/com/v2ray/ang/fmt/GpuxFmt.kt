package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.Utils
import java.net.URI
import java.net.URISyntaxException
import java.net.URLEncoder

/** GPUX owns the two transport credentials and port numbers, independently of stream settings. */
object GpuxFmt {
    private val credential = Regex("[a-fA-F0-9]{64}")
    private val domainLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
    private val decimalPort = Regex("[0-9]{1,5}")

    private fun validKey(input: String) = credential.matches(input) && input.any { it != '0' }

    fun valid(item: ProfileItem): Boolean {
        val host = item.server.orEmpty()
        val name = item.sni.orEmpty()
        val password = item.password.orEmpty()
        val udpKey = item.gpuxUdpKey.orEmpty()
        val tcp = item.serverPort.orEmpty()
        val udp = item.gpuxUdpPort.orEmpty()
        if (!decimalPort.matches(tcp) || !decimalPort.matches(udp)) return false
        if (tcp.toInt() !in 1..65535 || udp.toInt() !in 1..65535 || tcp.toInt() == udp.toInt()) return false
        if (!Utils.isPureIpAddress(host) || host.contains('%') || host.contains('[') || host.contains(']')) return false
        if (host == "0.0.0.0" || host == "::" || host.startsWith("ff", ignoreCase = true)) return false
        if (!host.contains(':') && (host.substringBefore('.').toIntOrNull() ?: 255) >= 224) return false
        return name.length in 1..253 && name.split('.').all(domainLabel::matches)
            && validKey(password) && validKey(udpKey) && !password.equals(udpKey, ignoreCase = true)
    }

    fun parse(raw: String): ProfileItem? {
        if (raw.length > 4096 || raw.any(Char::isISOControl)) return null
        val uri = try {
            URI(raw)
        } catch (_: URISyntaxException) {
            // A malformed link is invalid input. URISyntaxException includes credentials.
            return null
        }
        if (uri.scheme != "gpux" || uri.path !in listOf("", "/")) return null
        val keys = uri.rawUserInfo?.split(':') ?: return null
        if (keys.size != 2) return null
        val query = mutableMapOf<String, String>()
        for (part in uri.rawQuery?.split('&') ?: return null) {
            val fields = part.split('=', limit = 2)
            if (fields.size != 2 || fields[0] !in setOf("udp", "sni") || fields[0] in query) return null
            query[fields[0]] = fields[1]
        }
        val label = uri.fragment.orEmpty().ifEmpty { "GPUX" }
        if (label.any(Char::isISOControl)) return null
        val item = ProfileItem(
            configType = EConfigType.GPUX,
            server = uri.host?.removeSurrounding("[", "]"),
            serverPort = uri.port.toString(),
            sni = query["sni"],
            password = keys[0],
            gpuxUdpKey = keys[1],
            gpuxUdpPort = query["udp"],
            remarks = label,
            insecure = false
        )
        return item.takeIf(::valid)
    }

    /** The caller in AngConfigManager prepends the scheme. */
    fun toUri(item: ProfileItem): String {
        require(valid(item)) { "Invalid GPUX profile" }
        val ip = item.server.orEmpty()
        val address = if (ip.contains(':')) "[$ip]" else ip
        val label = URLEncoder.encode(item.remarks, "UTF-8").replace("+", "%20")
        return item.password + ":" + item.gpuxUdpKey + "@" + address + ":" + item.serverPort +
            "?udp=" + item.gpuxUdpPort + "&sni=" + item.sni + "#" + label
    }
}
