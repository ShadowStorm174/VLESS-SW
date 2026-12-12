package quest.pagebound.swvpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URI
import java.util.UUID

internal data class SwNode(val name: String, val server: String, val sni: String, val uuid: String) {
    fun toJson() = JSONObject().put("name", name).put("server", server)
        .put("sni", sni).put("uuid", uuid)
    companion object {
        fun fromJson(value: JSONObject) = SwNode(value.getString("name"), value.getString("server"),
            value.getString("sni"), value.getString("uuid"))
    }
}

internal object ProfileStore {
    fun directory(context: Context) = File(context.filesDir, "sw-profile")
    private fun prefs(context: Context) = context.getSharedPreferences("subscription", Context.MODE_PRIVATE)
    fun isReady(context: Context) = File(directory(context), "client.yaml").isFile
    fun url(context: Context): String = prefs(context).getString("url", "") ?: ""
    fun selected(context: Context): Int = prefs(context).getInt("selected", 0)
    fun updatedAt(context: Context): Long = prefs(context).getLong("updated", 0L)
    fun nodes(context: Context): List<SwNode> = try {
        val values = JSONArray(prefs(context).getString("nodes", "[]"))
        List(values.length()) { SwNode.fromJson(values.getJSONObject(it)) }
    } catch (_: Exception) { emptyList() }

    fun save(context: Context, link: String, candidates: List<SwNode>) {
        require(candidates.isNotEmpty()) { "В подписке нет прямых SW-хостов" }
        val oldName = nodes(context).getOrNull(selected(context))?.name
        val index = candidates.indexOfFirst { it.name == oldName }.takeIf { it >= 0 } ?: 0
        writeClient(context, candidates[index])
        val values = JSONArray()
        candidates.forEach { values.put(it.toJson()) }
        prefs(context).edit().putString("url", link).putString("nodes", values.toString())
            .putInt("selected", index).putLong("updated", System.currentTimeMillis()).apply()
    }

    fun select(context: Context, index: Int) {
        val node = nodes(context).getOrNull(index) ?: error("SW-хост не найден")
        writeClient(context, node)
        prefs(context).edit().putInt("selected", index).apply()
    }

    fun revoke(context: Context) {
        directory(context).deleteRecursively()
        prefs(context).edit().remove("nodes").remove("selected").remove("updated").apply()
    }

    private fun writeClient(context: Context, node: SwNode) {
        require(node.server.isNotBlank() && node.sni.isNotBlank()) { "Неполный SW-хост" }
        UUID.fromString(node.uuid)
        val config = JSONObject().put("mode", "fast").put("server", node.server)
            .put("sni", node.sni).put("uuid", node.uuid).put("profile", "chrome_131")
            .put("carrier", "h2-tunnel")
            .put("shaping", JSONObject().put("session_rotate", "off"))
        val folder = directory(context)
        check(folder.isDirectory || folder.mkdirs()) { "Не удалось создать каталог профиля" }
        val temporary = File(folder, "client-next.yaml")
        temporary.writeText(config.toString())
        val live = File(folder, "client.yaml")
        if (!temporary.renameTo(live)) {
            temporary.delete()
            error("Не удалось сохранить профиль")
        }
        File(folder, "server-ca.pem").delete()
    }

    fun runtimeConfig(context: Context): File {
        val folder = directory(context)
        val config = JSONObject(File(folder, "client.yaml").readText())
        val endpoint = URI("sw://${config.getString("server")}")
        val host = endpoint.host ?: error("Неверный адрес SW-сервера")
        val port = endpoint.port
        require(port in 1..65535) { "Неверный порт SW-сервера" }
        val addresses = InetAddress.getAllByName(host)
        val resolved = addresses.firstOrNull { it is Inet4Address } ?: addresses.firstOrNull()
            ?: error("Не удалось определить IP SW-сервера")
        val address = resolved.hostAddress
        config.put("server", if (resolved is Inet4Address) "$address:$port" else "[$address]:$port")
        return File(folder, "client-runtime.yaml").apply { writeText(config.toString()) }
    }

    fun tail(file: File, maximum: Int): String {
        if (!file.isFile) return "Журнал пока пуст"
        val length = file.length()
        val bytes = file.inputStream().use { input ->
            if (length > maximum) input.skip(length - maximum)
            input.readBytes()
        }
        return String(bytes, Charsets.UTF_8)
    }
}

