package quest.pagebound.swvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import hev.htproxy.TProxyService
import java.io.File
import java.io.FileWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/** A system VPN using SW as the only remote transport. */
class SwVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    @Volatile private var child: Process? = null
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var connectivity: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastNetwork: Network? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!ProfileStore.isReady(this)) {
            setStatus("профиль не загружен")
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(1, notification())
        if (running.compareAndSet(false, true)) {
            registerNetworkChanges()
            worker = Thread(::runLoop, "sw-vpn-watchdog").also { it.start() }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun runLoop() {
        while (running.get()) {
            try {
                runSession()
            } catch (error: Exception) {
                if (running.get()) appendLog("Ошибка VPN: ${error.message}")
            } finally {
                closeSession()
            }
            if (running.get()) {
                setStatus("переподключение")
                SystemClock.sleep(3000)
            }
        }
        setStatus("остановлен")
    }

    private fun runSession() {
        val profile = ProfileStore.directory(this)
        val binary = File(applicationInfo.nativeLibraryDir, "libswclient.so")
        check(binary.canExecute()) { "SW-клиент недоступен для этой архитектуры" }
        val command = mutableListOf(
            binary.absolutePath,
            "-config", File(profile, "client.yaml").absolutePath,
            "-listen", "127.0.0.1:19082"
        )
        File(profile, "server-ca.pem").takeIf { it.isFile }?.let {
            command.addAll(listOf("-root-ca", it.absolutePath))
        }
        setStatus("соединение с SW")
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        child = process
        Thread {
            process.inputStream.bufferedReader().useLines { lines -> lines.forEach(::appendLog) }
        }.start()
        val deadline = SystemClock.elapsedRealtime() + 20000
        while (running.get() && process.isAlive && SystemClock.elapsedRealtime() < deadline) {
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress("127.0.0.1", 19082), 300)
                }
                break
            } catch (_: Exception) {
                SystemClock.sleep(250)
            }
        }
        check(running.get() && process.isAlive) { "SW-клиент завершился до запуска VPN" }
        check(SystemClock.elapsedRealtime() < deadline) { "SW-клиент не открыл локальный SOCKS5" }

        val descriptor = Builder()
            .setSession("SW VPN")
            .setMtu(1500)
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd42:42:42::1", 128)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("2606:4700:4700::1111")
            .addDisallowedApplication(packageName)
            .establish() ?: error("Android не создал VPN-интерфейс")
        tunnel = descriptor
        val tunConfig = File(filesDir, "tun2socks.yml")
        tunConfig.writeText(
            """tunnel:
  mtu: 1500
  ipv4: 198.18.0.1
  ipv6: 'fd42:42:42::1'
  icmp: reply
socks5:
  address: 127.0.0.1
  port: 19082
  udp: udp
misc:
  log-level: warn
"""
        )
        val nativeThread = Thread {
            try {
                if (!TProxyService.TProxyStartService(tunConfig.absolutePath, descriptor.fd)) {
                    appendLog("tun2socks не запустился")
                }
            } catch (error: Throwable) {
                appendLog("Ошибка tun2socks: ${error.message}")
            }
        }.also { it.start() }
        val startDeadline = SystemClock.elapsedRealtime() + 5000
        while (running.get() && process.isAlive && !TProxyService.TProxyIsRunning() &&
            SystemClock.elapsedRealtime() < startDeadline) {
            SystemClock.sleep(100)
        }
        check(TProxyService.TProxyIsRunning()) { "tun2socks не поднялся" }
        setStatus("подключено")
        while (running.get() && process.isAlive && TProxyService.TProxyIsRunning()) {
            SystemClock.sleep(1000)
        }
        nativeThread.interrupt()
        if (running.get()) error("SW-соединение или VPN-интерфейс прервались")
    }

    private fun closeSession() {
        try {
            if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService()
        } catch (_: Throwable) { }
        tunnel?.close()
        tunnel = null
        child?.destroy()
        child = null
    }

    private fun stopVpn() {
        running.set(false)
        callback?.let {
            try { connectivity?.unregisterNetworkCallback(it) } catch (_: Exception) { }
        }
        callback = null
        closeSession()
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
                synchronized(this@SwVpnService) {
                    if (lastNetwork != null && lastNetwork != network) child?.destroy()
                    lastNetwork = network
                }
            }
            override fun onLost(network: Network) {
                synchronized(this@SwVpnService) {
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
            FileWriter(file, file.length() < 512 * 1024).buffered().use { it.appendLine(line) }
        } catch (_: Exception) { }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel("sw-active", "SW VPN", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "sw-active")
            .setContentTitle("SW VPN")
            .setContentText("Подключение через протокол SW")
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val START = "quest.pagebound.swvpn.START"
        const val STOP = "quest.pagebound.swvpn.STOP"
    }
}

