package quest.pagebound.swvpn

import android.net.Uri
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.UUID

/** Reads Remnawave subscriptions and accepts only explicitly named direct SW hosts. */
internal object SubscriptionClient {
    class Revoked : Exception("Подписка отключена или истекла")
    private const val MAX_BYTES = 2 * 1024 * 1024

    fun fetch(link: String): List<SwNode> {
        val uri = URI(link.trim())
        require(uri.scheme.equals("https", true) && !uri.host.isNullOrBlank() &&
            uri.userInfo == null && uri.fragment == null) { "Нужна HTTPS-ссылка на подписку Remnawave" }
        val connection = (URL(uri.toString()).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10000
            readTimeout = 15000
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", "v2rayNG/1.10.0 SWVPN/1.0")
            setRequestProperty("Accept", "text/plain, application/json")
            setRequestProperty("X-Device-OS", "android")
        }
        try {
            val status = connection.responseCode
            if (status in listOf(401, 403, 404, 410)) throw Revoked()
            if (status == 429 || status >= 500) throw IOException("Сервер подписки вернул HTTP $status")
            require(status == 200) { "Сервер подписки вернул HTTP $status" }
            require(connection.contentLengthLong <= MAX_BYTES) { "Слишком большая подписка" }
            val content = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(output.size() + count <= MAX_BYTES) { "Слишком большая подписка" }
                    output.write(buffer, 0, count)
                }
                output.toString(Charsets.UTF_8.name()).trim()
            }
            require(content.isNotEmpty()) { "Подписка пуста" }
            val nodes = parse(content)
            require(nodes.isNotEmpty()) { "В подписке нет прямых SW-хостов" }
            return nodes
        } finally { connection.disconnect() }
    }

    internal fun parse(raw: String): List<SwNode> {
        val data = raw.trim().removePrefix("\uFEFF")
        if (data.startsWith("{")) return parseXrayJson(data)
        val lines = if (data.contains("vless://")) data else {
            val compact = data.filterNot(Char::isWhitespace)
            try { String(Base64.decode(compact, Base64.DEFAULT), Charsets.UTF_8) }
            catch (_: IllegalArgumentException) { "" }
        }
        return lines.lineSequence().mapNotNull { parseVless(it.trim()) }
            .distinctBy { "${it.server}/${it.uuid}" }.toList()
    }

    private fun parseVless(link: String): SwNode? {
        if (!link.startsWith("vless://", true)) return null
        val uri = try { URI(link) } catch (_: Exception) { return null }
        val name = Uri.decode(uri.rawFragment ?: "")
        if (!isSw(name)) return null
        val host = uri.host ?: return null
        val port = uri.port
        if (port !in 1..65535 || isLocal(host)) return null
        val uuid = try { UUID.fromString(uri.userInfo).toString() } catch (_: Exception) { return null }
        val query = uri.rawQuery.orEmpty().split('&').mapNotNull {
            val parts = it.split('=', limit = 2)
            if (parts.size == 2) Uri.decode(parts[0]).lowercase() to Uri.decode(parts[1]) else null
        }.toMap()
        if (query["security"] != "tls") return null
        val sni = query["sni"] ?: query["servername"] ?: return null
        if (sni.isBlank()) return null
        return SwNode(name, "$host:$port", sni, uuid)
    }

    private fun parseXrayJson(data: String): List<SwNode> {
        val outbounds = try { JSONObject(data).getJSONArray("outbounds") }
            catch (_: Exception) { return emptyList() }
        val nodes = mutableListOf<SwNode>()
        for (i in 0 until outbounds.length()) {
            val item = outbounds.optJSONObject(i) ?: continue
            val name = item.optString("tag")
            if (!isSw(name) || item.optString("protocol") != "vless") continue
            val server = item.optJSONObject("settings")?.optJSONArray("vnext")?.optJSONObject(0) ?: continue
            val host = server.optString("address")
            val port = server.optInt("port")
            val uuid = server.optJSONArray("users")?.optJSONObject(0)?.optString("id") ?: continue
            val stream = item.optJSONObject("streamSettings") ?: continue
            if (stream.optString("security") != "tls" || isLocal(host) || port !in 1..65535) continue
            val sni = stream.optJSONObject("tlsSettings")?.optString("serverName") ?: continue
            if (sni.isBlank()) continue
            try { nodes.add(SwNode(name, "$host:$port", sni, UUID.fromString(uuid).toString())) }
            catch (_: Exception) { }
        }
        return nodes.distinctBy { "${it.server}/${it.uuid}" }
    }

    private fun isSw(name: String) = Regex("(?:^|[^A-Za-z])SW(?:$|[^A-Za-z])", RegexOption.IGNORE_CASE)
        .containsMatchIn(name)
    private fun isLocal(host: String) = host.equals("localhost", true) || host == "127.0.0.1" || host == "::1"
}

