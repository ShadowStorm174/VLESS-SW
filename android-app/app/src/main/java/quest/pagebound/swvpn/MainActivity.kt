package quest.pagebound.swvpn

import android.Manifest
import android.app.Activity
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.io.IOException
import java.text.DateFormat
import java.util.Date

/** A standalone SW VPN: one Remnawave subscription link, SW hosts and one connect action. */
class MainActivity : Activity() {
    private val background = 0xff0c1421.toInt()
    private val surface = 0xff172335.toInt()
    private val accent = 0xff45d6cb.toInt()
    private val muted = 0xffa6b6c8.toInt()
    private lateinit var linkInput: EditText
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var nodesBox: LinearLayout
    private lateinit var logs: TextView
    private lateinit var logCard: LinearLayout
    private lateinit var logToggle: Button
    private lateinit var connect: Button
    private lateinit var progress: ProgressBar
    private val handler = Handler(Looper.getMainLooper())
    private val ticker = object : Runnable {
        override fun run() { refresh(); handler.postDelayed(this, 2000) }
    }
    @Volatile private var loading = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = background
        window.navigationBarColor = background
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1002)

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(28))
        }
        val scroll = ScrollView(this).apply {
            setBackgroundColor(this@MainActivity.background)
            isFillViewport = true
            addView(content)
        }
        content.text("SW VPN", 32, Color.WHITE, true)
        content.text("Прямое защищённое соединение", 14, muted)
        val statusCard = content.card()
        status = statusCard.text("Отключено", 23, Color.WHITE, true)
        detail = statusCard.text("Добавьте ссылку на подписку Remnawave", 14, muted)
        progress = ProgressBar(this).apply {
            visibility = View.GONE
            isIndeterminate = true
            statusCard.addView(this, LinearLayout.LayoutParams(dp(28), dp(28)))
        }

        content.section("ПОДПИСКА REMNAWAVE")
        val subscription = content.card()
        linkInput = EditText(this).apply {
            hint = "https://api.pagebound.quest/..."
            setHintTextColor(0xff71859c.toInt())
            setTextColor(Color.WHITE)
            textSize = 14f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            isSingleLine = true
            setSelectAllOnFocus(true)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(0xff0e1929.toInt(), 12)
        }
        subscription.addView(linkInput, LinearLayout.LayoutParams(-1, dp(52)))
        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        actions.button("Вставить", false) { pasteLink() }
        actions.button("Обновить", false) { loadSubscription() }
        subscription.addView(actions)
        subscription.text("Ссылка хранится только на этом устройстве. После обновления доступны SW-хосты из подписки.", 12, muted)

        content.section("SW-ХОСТЫ")
        nodesBox = content.card()
        content.section("ПОДКЛЮЧЕНИЕ")
        connect = content.button("Подключить", true) { connectOrDisconnect() }
        content.text("Весь трафик устройства, включая TCP, UDP и DNS, проходит через системный VPN и транспорт SW.", 13, muted)
        content.section("ДИАГНОСТИКА")
        logToggle = content.button("Показать журнал", false) {
            logCard.visibility = if (logCard.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            logToggle.text = if (logCard.visibility == View.VISIBLE) "Скрыть журнал" else "Показать журнал"
            refresh()
        }
        logCard = content.card().apply { visibility = View.GONE }
        logs = logCard.text("Журнал пока пуст", 11, muted).apply {
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        setContentView(scroll)
        refresh()
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(ticker)
        handler.post(ticker)
    }

    override fun onPause() {
        handler.removeCallbacks(ticker)
        super.onPause()
    }

    @Deprecated("VPN consent uses Activity result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_CONSENT) {
            if (resultCode == RESULT_OK) startVpn() else toast("Разрешение VPN не выдано")
        }
    }

    private fun pasteLink() {
        val clipboard = getSystemService(ClipboardManager::class.java)
        val item = clipboard.primaryClip?.getItemAt(0)
        if (clipboard.primaryClipDescription?.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN) == true ||
            clipboard.primaryClipDescription?.hasMimeType(ClipDescription.MIMETYPE_TEXT_HTML) == true
        ) linkInput.setText(item?.coerceToText(this)?.toString().orEmpty())
    }

    private fun loadSubscription(after: (() -> Unit)? = null) {
        if (loading) return
        val link = linkInput.text.toString().trim().ifBlank { ProfileStore.url(this) }
        if (link.isBlank()) { toast("Вставьте ссылку на подписку Remnawave"); return }
        loading = true
        progress.visibility = View.VISIBLE
        Thread({
            try {
                val nodes = SubscriptionClient.fetch(link)
                ProfileStore.save(this, link, nodes)
                runOnUiThread {
                    linkInput.setText("")
                    toast("Найдено SW-хостов: ${nodes.size}")
                    refresh()
                    after?.invoke()
                }
            } catch (_: SubscriptionClient.Revoked) {
                ProfileStore.revoke(this)
                stopVpn()
                runOnUiThread { toast("Подписка отключена или истекла"); refresh() }
            } catch (error: IOException) {
                val cached = ProfileStore.isReady(this) && ProfileStore.url(this) == link
                runOnUiThread {
                    if (cached && after != null) {
                        toast("Подписка недоступна; подключаю сохранённый SW-профиль")
                        after.invoke()
                    } else toast("Не удалось обновить: ${error.message}")
                    refresh()
                }
            } catch (error: Exception) {
                runOnUiThread { toast("Не удалось обновить: ${error.message}"); refresh() }
            } finally {
                runOnUiThread { loading = false; progress.visibility = View.GONE }
            }
        }, "sw-subscription").start()
    }

    private fun connectOrDisconnect() {
        val current = state()
        if (current in listOf("подключено", "соединение с SW", "переподключение")) {
            stopVpn()
            refresh()
            return
        }
        loadSubscription {
            if (!ProfileStore.isReady(this)) return@loadSubscription
            val consent = VpnService.prepare(this)
            if (consent != null) startActivityForResult(consent, VPN_CONSENT) else startVpn()
        }
    }

    private fun startVpn() {
        startForegroundService(Intent(this, SwVpnService::class.java).setAction(SwVpnService.START))
        refresh()
    }

    private fun stopVpn() {
        startService(Intent(this, SwVpnService::class.java).setAction(SwVpnService.STOP))
    }

    private fun state(): String {
        val saved = getSharedPreferences("sw", MODE_PRIVATE).getString("status", "остановлен") ?: "остановлен"
        if (saved != "подключено") return saved
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val stillActive = connectivity.allNetworks.any { network ->
            val capabilities = connectivity.getNetworkCapabilities(network)
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                capabilities.ownerUid == applicationInfo.uid
        }
        if (stillActive) return saved
        getSharedPreferences("sw", MODE_PRIVATE).edit().putString("status", "остановлен").apply()
        return "остановлен"
    }

    private fun refresh() {
        if (!::status.isInitialized) return
        val current = state()
        val active = current == "подключено"
        status.text = if (active) "Подключено" else if (current == "остановлен" || current == "отключение") "Отключено" else current
        status.setTextColor(if (active) accent else Color.WHITE)
        val nodes = ProfileStore.nodes(this)
        val selected = ProfileStore.selected(this)
        val updated = ProfileStore.updatedAt(this)
        val node = nodes.getOrNull(selected)
        detail.text = when {
            node == null -> "Добавьте ссылку на подписку Remnawave"
            updated > 0 -> "${node.name}  ·  обновлено ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(updated))}"
            else -> node.name
        }
        connect.text = if (active || current == "соединение с SW" || current == "переподключение") "Отключить" else "Подключить"
        nodesBox.removeAllViews()
        if (nodes.isEmpty()) nodesBox.text("SW-хостов пока нет", 14, muted)
        nodes.forEachIndexed { index, candidate ->
            val row = nodesBox.text("${if (index == selected) "●" else "○"}  ${candidate.name}\n     ${candidate.server}", 15,
                if (index == selected) accent else Color.WHITE)
            row.setOnClickListener {
                if (index == ProfileStore.selected(this)) return@setOnClickListener
                stopVpn()
                ProfileStore.select(this, index)
                refresh()
            }
        }
        if (logCard.visibility == View.VISIBLE) {
            logs.text = try { ProfileStore.tail(File(filesDir, "sw-client.log"), 3000) }
                catch (_: Exception) { "Журнал недоступен" }
        }
    }

    private fun LinearLayout.card(): LinearLayout {
        val card = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = rounded(surface, 18)
        }
        addView(card, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(14); bottomMargin = dp(10) })
        return card
    }

    private fun LinearLayout.section(value: String) {
        text(value, 12, accent, true).setPadding(0, dp(18), 0, 0)
    }

    private fun LinearLayout.text(value: String, size: Int, color: Int, bold: Boolean = false): TextView {
        val view = TextView(this@MainActivity).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            if (bold) setTypeface(null, Typeface.BOLD)
            setPadding(0, 0, 0, dp(8))
        }
        addView(view)
        return view
    }

    private fun LinearLayout.button(value: String, primary: Boolean, action: () -> Unit): Button {
        val button = Button(this@MainActivity).apply {
            text = value
            isAllCaps = false
            textSize = if (primary) 17f else 14f
            setTextColor(if (primary) this@MainActivity.background else Color.WHITE)
            background = rounded(if (primary) accent else 0xff26394f.toInt(), 14)
            setOnClickListener { action() }
        }
        val params = if (orientation == LinearLayout.HORIZONTAL)
            LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginEnd = dp(8) }
        else LinearLayout.LayoutParams(-1, dp(54)).apply { topMargin = dp(8) }
        addView(button, params)
        return button
    }

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun toast(value: String) = Toast.makeText(this, value, Toast.LENGTH_LONG).show()

    companion object { private const val VPN_CONSENT = 1003 }
}

