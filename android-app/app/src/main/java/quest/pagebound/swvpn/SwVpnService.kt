package quest.pagebound.swvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import hev.htproxy.TProxyService
import java.io.File
import java.io.FileWriter
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
        try {
            while (running.get()) {
                try {
                    runSession()
                } catch (error: Exception) {
                    if (running.get()) appendLog("Ошибка VPN: ${error.message}")
                } finally {
                    child?.destroy()
                    child = null
                }
                if (running.get()) {
                    // Keep the TUN route while restoring the SW transport.
                    setStatus("переподключение")
                    SystemClock.sleep(3000)
                }
            }
        } finally {
            closeSession()
            setStatus("остановлен")
        }
    }

    private fun runSession() {
        val profile = ProfileStore.directory(this)
        val binary = File(applicationInfo.nativeLibraryDir, "libswclient.so")
        check(binary.canExecute()) { "SW-клиент недоступен для этой архитектуры" }
        val port = ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val ready = CountDownLatch(1)
        val command = mutableListOf(
            binary.absolutePath,
            "-config", File(profile, "client.yaml").absolutePath,
            "-listen", "127.0.0.1:$port"
        )
        File(profile, "server-ca.pem").takeIf { it.isFile }?.let {
            command.addAll(listOf("-root-ca", it.absolutePath))
        }
        setStatus("соединение с SW")
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        child = process
        Thread {
            process.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    appendLog(line)
                    if (line.trim() == "SOCKS5 listening on 127.0.0.1:$port") ready.countDown()
                }
            }
        }.start()
        val deadline = SystemClock.elapsedRealtime() + 20000
        while (running.get() && process.isAlive && SystemClock.elapsedRealtime() < deadline) {
            if (ready.await(250, TimeUnit.MILLISECONDS)) break
        }
        check(running.get() && process.isAlive) { "SW-клиент завершился до запуска VPN" }
        check(ready.count == 0L) { "SW-клиент не открыл локальный SOCKS5" }

        if (tunnel == null) tunnel = Builder()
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
        val descriptor = tunnel ?: error("VPN-интерфейс потерян")
        val tunConfig = File(filesDir, "tun2socks.yml")
        tunConfig.writeText(
            """tunnel:
  mtu: 1500
  ipv4: 198.18.0.1
  ipv6: 'fd42:42:42::1'
  icmp: reply
socks5:
  address: 127.0.0.1
  port: $port
  udp: udp
misc:
  log-level: warn
"""
        )
        if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService()
        check(TProxyService.TProxyStartService(tunConfig.absolutePath, descriptor.fd)) {
            "tun2socks не запустился"
        }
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
        child?.destroy()
        worker?.interrupt()
        setStatus("отключение")
    }

    private fun registerNetworkChanges() {
        connectivity = getSystemService(ConnectivityManager::class.java)
        callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(this@SwVpnService) {
                    val physical = connectivity?.getNetworkCapabilities(network)
                        ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
                    if (!physical) return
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
        connectivity?.registerDefaultNetworkCallback(callback!!)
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

