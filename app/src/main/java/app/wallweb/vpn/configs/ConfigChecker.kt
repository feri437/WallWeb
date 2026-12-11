package app.wallweb.vpn.configs

import android.content.Context
import app.wallweb.vpn.Config
import app.wallweb.vpn.DiagLog
import app.wallweb.vpn.vpn.TunnelProber
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Validation state of one config link (Farham: «لینکا رو هم چک کن»). */
data class CheckedConfig(
    val config: V2RayConfig,
    /** Resolved server IP (null = DNS failed). */
    val serverIp: String? = null,
    /** TCP connect time to server:port; null = unreachable/dead. */
    val tcpPingMs: Long? = null,
    /** Real delay through the config (Xray + HTTPS); null = untested. */
    val realDelayMs: Long? = null,
    val realDelayFailed: Boolean = false,
    val ipInfo: IpInfo? = null,
) {
    val alive: Boolean get() = tcpPingMs != null
    val countryCode: String? get() = ipInfo?.countryCode
}

object ConfigChecker {

    private const val TCP_TIMEOUT_MS = 4_000
    private const val PARALLEL = 24

    /**
     * Validate every link: resolve + TCP ping in parallel. Dead links
     * stay in the list marked (UI filters by default), counts honest.
     * Blocking — IO dispatcher. [onProgress] called with done/total.
     */
    fun checkAll(
        configs: List<V2RayConfig>,
        onProgress: (Int, Int) -> Unit = { _, _ -> },
    ): List<CheckedConfig> {
        // Resolve each distinct host once, IN PARALLEL (v0.6.1):
        // v0.6.0 resolved sequentially, so ~15 dead hosts at 6-9 s
        // per race took minutes before any card/country appeared.
        val hosts = configs.map { it.server }.distinct()
        val resolvePool = Executors.newFixedThreadPool(16)
        val hostIps = try {
            hosts.map { host ->
                host to resolvePool.submit(Callable {
                    IpInfoLookup.resolveServerIp(host)
                })
            }.associate { (host, future) ->
                host to try {
                    future.get(20, TimeUnit.SECONDS)
                } catch (_: Throwable) {
                    null
                }
            }
        } finally {
            resolvePool.shutdownNow()
        }
        DiagLog.log(
            "config hosts resolved",
            "hosts=${hosts.size} resolved=${hostIps.values.count { it != null }}",
        )
        val pool = Executors.newFixedThreadPool(PARALLEL)
        val done = java.util.concurrent.atomic.AtomicInteger(0)
        try {
            val futures = configs.map { config ->
                pool.submit(Callable {
                    val checked = checkOne(config, hostIps[config.server])
                    onProgress(done.incrementAndGet(), configs.size)
                    checked
                })
            }
            val results = futures.map {
                try {
                    it.get(30, TimeUnit.SECONDS)
                } catch (_: Throwable) {
                    null
                }
            }.filterNotNull()
            val alive = results.count { it.alive }
            DiagLog.log(
                "config links checked",
                "total=${configs.size} alive=$alive dead=${configs.size - alive}",
            )
            return results.sortedWith(
                compareBy<CheckedConfig> { if (it.alive) 0 else 1 }
                    .thenBy { it.tcpPingMs ?: Long.MAX_VALUE },
            )
        } finally {
            pool.shutdownNow()
        }
    }

    fun checkOne(
        config: V2RayConfig,
        resolvedIp: String? = IpInfoLookup.resolveServerIp(config.server),
    ): CheckedConfig {
        val ip = resolvedIp ?: return CheckedConfig(config)
        val started = System.currentTimeMillis()
        val ping = try {
            Socket().use { socket ->
                socket.connect(
                    InetSocketAddress(ip, config.port), TCP_TIMEOUT_MS,
                )
                System.currentTimeMillis() - started
            }
        } catch (_: Throwable) {
            null
        }
        return CheckedConfig(config, serverIp = ip, tcpPingMs = ping)
    }

    /**
     * Real delay: run a throwaway Xray instance for this one config
     * and time a real HTTPS request through its SOCKS5. Sequential by
     * nature (one temp port) — used on tap / top-N batch. Blocking.
     */
    fun realDelay(
        context: Context,
        config: V2RayConfig,
        timeoutMs: Int = 15_000,
    ): Long? {
        val xray = XrayProcess(context)
        if (!xray.binaryPresent()) return null
        val serverIp = IpInfoLookup.resolveServerIp(config.server)
        val json = XrayConfigBuilder.build(
            config, Config.XRAY_TEST_PORT, serverIpOverride = serverIp,
        )
        if (!xray.start(json, tag = "test")) return null
        try {
            // Wait for SOCKS bind, then probe (warm: second attempt).
            val deadline = System.currentTimeMillis() + 5_000
            var socksUp = false
            while (System.currentTimeMillis() < deadline) {
                try {
                    Socket().use {
                        it.connect(
                            InetSocketAddress(
                                "127.0.0.1", Config.XRAY_TEST_PORT,
                            ),
                            800,
                        )
                    }
                    socksUp = true
                    break
                } catch (_: Throwable) {
                    Thread.sleep(250)
                }
            }
            if (!socksUp) return null
            var probe = TunnelProber.probeOnce(
                timeoutMs = timeoutMs, port = Config.XRAY_TEST_PORT,
                latencyAttempts = 2,
            )
            if (!probe.success) {
                probe = TunnelProber.probeOnce(
                    timeoutMs = timeoutMs, port = Config.XRAY_TEST_PORT,
                    latencyAttempts = 2,
                )
            }
            DiagLog.log(
                "config real delay",
                "name=${config.name} protocol=${config.protocol} " +
                    "ok=${probe.success} delay=${probe.latencyMs}ms " +
                    "exit=${probe.exitCountry}",
            )
            return if (probe.success) probe.latencyMs else null
        } finally {
            xray.stop()
        }
    }

    /**
     * Batch real delay, v2rayNG-style (Farham order): ONE Xray
     * instance with an inbound+outbound per config, HTTPS request
     * timed through each config in parallel. No TUN / VPN
     * permission needed. Chunks of 20 to bound ports/sockets.
     * Returns dedupeKey -> delay ms (null = failed/dead).
     * Blocking — IO dispatcher.
     */
    fun realDelayBatch(
        context: Context,
        items: List<CheckedConfig>,
        onProgress: (Int, Int) -> Unit = { _, _ -> },
    ): Map<String, Long?> {
        val result = mutableMapOf<String, Long?>()
        val xray = XrayProcess(context)
        if (!xray.binaryPresent()) {
            DiagLog.log("config real ping batch", "xray binary missing")
            return items.associate { it.config.dedupeKey to null }
        }
        val basePort = 21_000
        var done = 0
        for (chunk in items.chunked(20)) {
            val json = XrayConfigBuilder.buildBatch(
                chunk.map { it.config },
                chunk.map { it.serverIp },
                basePort,
            )
            if (!xray.start(json, tag = "test")) {
                chunk.forEach { result[it.config.dedupeKey] = null }
                done += chunk.size
                onProgress(done, items.size)
                continue
            }
            try {
                // Wait for first SOCKS bind (core start / bad config).
                val deadline = System.currentTimeMillis() + 5_000
                var up = false
                while (System.currentTimeMillis() < deadline) {
                    try {
                        Socket().use {
                            it.connect(
                                InetSocketAddress("127.0.0.1", basePort), 800,
                            )
                        }
                        up = true
                        break
                    } catch (_: Throwable) {
                        if (!xray.isRunning) break
                        Thread.sleep(200)
                    }
                }
                if (!up) {
                    DiagLog.log(
                        "config real ping batch",
                        "xray test instance failed to bind " +
                            "tail=${xray.logTail().takeLast(2)}",
                    )
                    chunk.forEach { result[it.config.dedupeKey] = null }
                    done += chunk.size
                    onProgress(done, items.size)
                    continue
                }
                val pool = Executors.newFixedThreadPool(chunk.size)
                try {
                    val futures = chunk.mapIndexed { index, item ->
                        item to pool.submit(Callable {
                            TunnelProber.timedTraceMs(
                                port = basePort + index,
                                timeoutMs = 8_000,
                            )
                        })
                    }
                    for ((item, future) in futures) {
                        result[item.config.dedupeKey] = try {
                            future.get(12, TimeUnit.SECONDS)
                        } catch (_: Throwable) {
                            null
                        }
                        done++
                        onProgress(done, items.size)
                    }
                } finally {
                    pool.shutdownNow()
                }
            } finally {
                xray.stop()
            }
        }
        val ok = result.values.count { it != null }
        DiagLog.log(
            "config real ping batch",
            "total=${items.size} ok=$ok dead=${items.size - ok}",
        )
        return result
    }
}
