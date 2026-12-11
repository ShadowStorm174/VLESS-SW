package quest.pagebound.swcompanion

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var logs: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1002)

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 40)
        }
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.rgb(17, 24, 35))
            addView(content)
        }
        content.label("SW Companion", 27, Color.WHITE)
        content.label("Локальный адаптер для INCY и транспорта SW", 15, 0xffaebacb.toInt())
        status = content.label("", 17, 0xff74d5e8.toInt())
        content.button("Импортировать пакет SW (.zip)") {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/zip"
            }, PICK_PACKAGE)
        }
        content.button("Запустить адаптер") {
            if (!ProfileStore.isReady(this)) {
                toast("Сначала импортируйте пакет SW")
            } else {
                startForegroundService(Intent(this, SwService::class.java).setAction(SwService.START))
                refresh()
            }
        }
        content.button("Остановить адаптер") {
            startService(Intent(this, SwService::class.java).setAction(SwService.STOP))
            refresh()
        }
        content.button("Обновить состояние") { refresh() }
        content.label(
            "В INCY исключите SW Companion из VPN для приложений. Затем обновите подписку " +
                "при отключённом VPN и выберите NL · SW. Уведомление SW Companion должно оставаться активным.",
            15, 0xffc7cfda.toInt()
        )
        content.label("Последние строки журнала", 17, Color.WHITE)
        logs = content.label("", 12, 0xffaebacb.toInt())
        setContentView(scroll)
        refresh()
    }

    override fun onResume() {
        super.onResume()
        if (::status.isInitialized) refresh()
    }

    @Deprecated("Android activity result API is sufficient for this small app")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != PICK_PACKAGE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        try {
            contentResolver.openInputStream(uri)?.use { ProfileStore.importZip(this, it) }
                ?: error("Не удалось открыть пакет")
            toast("Пакет импортирован. Если адаптер работает, перезапустите его.")
        } catch (error: Exception) {
            toast("Ошибка импорта: ${error.message}")
        }
        refresh()
    }

    private fun refresh() {
        val loaded = if (ProfileStore.isReady(this)) "загружен" else "не загружен"
        val state = getSharedPreferences("sw", MODE_PRIVATE).getString("status", "остановлен")
        status.text = "Пакет: $loaded\nАдаптер: $state"
        logs.text = try {
            ProfileStore.tail(File(filesDir, "sw-client.log"), 4000)
        } catch (error: Exception) {
            "Журнал недоступен: ${error.message}"
        }
    }

    private fun LinearLayout.label(value: String, size: Int, color: Int) = TextView(this@MainActivity).also {
        it.text = value
        it.textSize = size.toFloat()
        it.setTextColor(color)
        it.setPadding(0, 0, 0, 24)
        addView(it)
    }

    private fun LinearLayout.button(value: String, action: (View) -> Unit) {
        addView(Button(this@MainActivity).apply {
            text = value
            isAllCaps = false
            setOnClickListener(action)
        }, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = 12 })
    }

    private fun toast(value: String) = Toast.makeText(this, value, Toast.LENGTH_LONG).show()

    companion object { private const val PICK_PACKAGE = 1001 }
}
