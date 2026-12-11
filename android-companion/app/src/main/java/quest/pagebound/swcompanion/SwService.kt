package quest.pagebound.swcompanion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.IBinder
import android.os.SystemClock
import java.io.File
import java.io.FileWriter
import java.util.concurrent.atomic.AtomicBoolean

class SwService : Service() {
    private val running = AtomicBoolean(false)
    @Volatile private var child: Process? = null
    private var worker: Thread? = null
    private var connectivity: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastNetwork: Network? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stopAdapter()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!ProfileStore.isReady(this)) {
            setStatus("пакет не загружен")
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(1, notification())
        if (running.compareAndSet(false, true)) {
            registerNetworkChanges()
            worker = Thread(::runLoop, "sw-client-watchdog").also { it.start() }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopAdapter()
        super.onDestroy()
    }

    private fun runLoop() {
        while (running.get()) {
            try {
                val path = ProfileStore.directory(this)
                val binary = File(applicationInfo.nativeLibraryDir, "libswclient.so")
                check(binary.canExecute()) { "SW-бинарник недоступен" }
                val command = mutableListOf(
                    binary.absolutePath,
                    "-config", File(path, "client.yaml").absolutePath,
                    "-vless-listen", "127.0.0.1:19082",
                    "-vless-tls-cert", File(path, "local-cert.pem").absolutePath,
                    "-vless-tls-key", File(path, "local-key.pem").absolutePath
                )
                File(path, "server-ca.pem").takeIf { it.isFile }?.let {
                    command.addAll(listOf("-root-ca", it.absolutePath))
                }
                val process = ProcessBuilder(command).redirectErrorStream(true).start()
                child = process
                setStatus("запущен")
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach(::appendLog)
                }
                val exit = process.waitFor()
                if (running.get()) appendLog("SW завершился с кодом $exit; перезапуск")
            } catch (error: Exception) {
                if (running.get()) appendLog("Ошибка адаптера: ${error.message}")
            } finally {
                child = null
            }
            if (running.get()) {
                setStatus("переподключение")
                SystemClock.sleep(3000)
            }
        }
        setStatus("остановлен")
    }

    private fun stopAdapter() {
        running.set(false)
        callback?.let {
            try { connectivity?.unregisterNetworkCallback(it) } catch (_: Exception) { }
        }
        callback = null
        child?.destroy()
        worker?.interrupt()
        setStatus("остановлен")
    }

    private fun registerNetworkChanges() {
        connectivity = getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(this@SwService) {
                    if (lastNetwork != null && lastNetwork != network) child?.destroy()
                    lastNetwork = network
                }
            }
            override fun onLost(network: Network) {
                synchronized(this@SwService) {
                    if (lastNetwork == network) {
                        lastNetwork = null
                        child?.destroy()
                    }
                }
            }
        }
        connectivity?.registerNetworkCallback(request, callback!!)
    }

    private fun setStatus(value: String) {
        getSharedPreferences("sw", MODE_PRIVATE).edit().putString("status", value).apply()
    }

    private fun appendLog(line: String) {
        val file = File(filesDir, "sw-client.log")
        try {
            FileWriter(file, file.length() < 512 * 1024).buffered().use {
                it.appendLine(line)
            }
        } catch (_: Exception) { }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel("sw-active", "SW соединение", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "sw-active")
            .setContentTitle("SW Companion")
            .setContentText("Локальный SW-адаптер работает")
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val START = "quest.pagebound.swcompanion.START"
        const val STOP = "quest.pagebound.swcompanion.STOP"
    }
}
