package quest.pagebound.swvpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.net.VpnService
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
        content.label("SW VPN", 27, Color.WHITE)
        content.label("Самостоятельное VPN-подключение через протокол SW", 15, 0xffaebacb.toInt())
        status = content.label("", 17, 0xff74d5e8.toInt())
        content.button("Импортировать пакет SW (.zip)") {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/zip"
            }, PICK_PACKAGE)
        }
        content.button("Подключить SW VPN") {
            if (!ProfileStore.isReady(this)) {
                toast("Сначала импортируйте пакет SW")
            } else {
                val consent = VpnService.prepare(this)
                if (consent != null) startActivityForResult(consent, VPN_CONSENT)
                else startVpn()
            }
        }
        content.button("Отключить SW VPN") {
            startService(Intent(this, SwVpnService::class.java).setAction(SwVpnService.STOP))
            refresh()
        }
        content.button("Обновить состояние") { refresh() }
        content.label(
            "Импортируйте личный ZIP из swctl и разрешите создание VPN. " +
                "Приложение само направляет TCP, UDP и DNS через SW. INCY не требуется.",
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
        if (requestCode == VPN_CONSENT) {
            if (resultCode == RESULT_OK) startVpn() else toast("Разрешение VPN не выдано")
            return
        }
        if (requestCode != PICK_PACKAGE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        try {
            contentResolver.openInputStream(uri)?.use { ProfileStore.importZip(this, it) }
                ?: error("Не удалось открыть пакет")
            toast("Профиль импортирован. Если VPN работает, переподключитесь.")
        } catch (error: Exception) {
            toast("Ошибка импорта: ${error.message}")
        }
        refresh()
    }

    private fun refresh() {
        val loaded = if (ProfileStore.isReady(this)) "загружен" else "не загружен"
        val state = getSharedPreferences("sw", MODE_PRIVATE).getString("status", "остановлен")
        status.text = "Профиль: $loaded\nVPN: $state"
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

    private fun startVpn() {
        startForegroundService(Intent(this, SwVpnService::class.java).setAction(SwVpnService.START))
        refresh()
    }

    companion object {
        private const val PICK_PACKAGE = 1001
        private const val VPN_CONSENT = 1003
    }
}

