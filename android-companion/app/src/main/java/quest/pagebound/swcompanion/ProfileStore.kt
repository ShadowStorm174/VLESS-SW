package quest.pagebound.swcompanion

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.security.cert.CertificateFactory
import java.util.zip.ZipInputStream

internal object ProfileStore {
    private val allowed = setOf("client.yaml", "local-cert.pem", "local-key.pem", "server-ca.pem")
    private val required = setOf("client.yaml", "local-cert.pem", "local-key.pem")
    private const val MAX_FILE = 1024 * 1024

    fun directory(context: Context) = File(context.filesDir, "sw-profile")

    fun isReady(context: Context) = required.all { File(directory(context), it).isFile }

    fun importZip(context: Context, input: InputStream) {
        val stage = File(context.filesDir, "sw-profile-next")
        stage.deleteRecursively()
        check(stage.mkdir()) { "Не удалось создать временную папку" }
        val found = mutableSetOf<String>()
        try {
            ZipInputStream(input).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    val name = entry.name
                    if (name !in allowed) continue
                    require(found.add(name)) { "Повтор файла в архиве: $name" }
                    val output = File(stage, name)
                    output.outputStream().use { stream ->
                        val buffer = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val count = zip.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= MAX_FILE) { "Слишком большой файл: $name" }
                            stream.write(buffer, 0, count)
                        }
                    }
                    zip.closeEntry()
                }
            }
            require(found.containsAll(required)) { "В архиве отсутствуют настройки или TLS-ключ" }
            val config = JSONObject(File(stage, "client.yaml").readText())
            for (field in listOf("server", "sni", "uuid", "local_vless_uuid")) {
                require(config.optString(field).isNotBlank()) { "Нет поля $field" }
            }
            File(stage, "local-cert.pem").inputStream().use {
                CertificateFactory.getInstance("X.509").generateCertificate(it)
            }
            val live = directory(context)
            val backup = File(context.filesDir, "sw-profile-old")
            backup.deleteRecursively()
            if (live.exists()) check(live.renameTo(backup)) { "Не удалось сохранить старый пакет" }
            if (!stage.renameTo(live)) {
                if (backup.exists()) backup.renameTo(live)
                error("Не удалось применить новый пакет")
            }
            backup.deleteRecursively()
        } finally {
            stage.deleteRecursively()
        }
    }

    fun tail(file: File, maximum: Int): String {
        if (!file.isFile) return "Журнал пока пуст"
        require(file.length() <= MAX_FILE) { "Журнал слишком большой" }
        val bytes = file.readBytes()
        return String(bytes, (bytes.size - maximum).coerceAtLeast(0), bytes.size.coerceAtMost(maximum))
    }
}
