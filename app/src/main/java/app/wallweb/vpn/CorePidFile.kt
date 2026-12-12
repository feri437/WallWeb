package app.wallweb.vpn

import android.content.Context
import android.system.Os
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Orphan-core reaping (v0.7.13): a core child can outlive
 * the app process (force-stop/crash) holding its SOCKS
 * port; the next start then bind-fails or, worse, probes
 * are answered by the orphan. Each core persists
 * pid+startTime+port+binary; on start, a recorded pid
 * whose /proc cmdline still names the binary and whose
 * port is bound is killed (same-UID only). A bound port
 * with no matching recorded pid is a specific error.
 */
object CorePidFile {

    private fun file(context: Context, name: String): File =
        File(context.filesDir, "core-$name.pid")

    fun record(
        context: Context, name: String, process: Process,
        port: Int, binaryName: String,
    ) {
        try {
            val pid = pidOf(process) ?: return
            // 5th field: /proc start-time ticks of THIS
            // process incarnation, verified before any
            // kill so a reused pid is never signalled
            // (cores audit PART A; the wall-clock field
            // alone could not prove identity).
            val ticks = procStartTicks(pid) ?: 0L
            file(context, name).writeText(
                "$pid ${System.currentTimeMillis()} $port " +
                    "$binaryName $ticks",
            )
        } catch (_: Throwable) {
        }
    }

    fun clear(context: Context, name: String) {
        try { file(context, name).delete() } catch (_: Throwable) {}
    }

    private fun pidOf(process: Process): Long? = try {
        val m = process.javaClass.getMethod("pid")
        (m.invoke(process) as Number).toLong()
    } catch (_: Throwable) {
        try {
            val f = process.javaClass.getDeclaredField("pid")
            f.isAccessible = true
            (f.get(process) as Number).toLong()
        } catch (_: Throwable) {
            null
        }
    }

    /** /proc/<pid>/stat starttime (field 22), or null. */
    private fun procStartTicks(pid: Long): Long? = try {
        val stat = File("/proc/$pid/stat").readText()
        // comm is parenthesised and may contain spaces;
        // fields after the last ')' start at field 3
        // (state), so starttime (field 22) is index 19.
        stat.substringAfterLast(')').trim().split(" ")
            .getOrNull(19)?.toLongOrNull()
    } catch (_: Throwable) {
        null
    }

    fun portBound(port: Int): Boolean = try {
        Socket().use {
            it.connect(InetSocketAddress("127.0.0.1", port), 250)
        }
        true
    } catch (_: Throwable) {
        false
    }

    /**
     * Reap a recorded orphan for any of [cores] (name to
     * binary) sharing [port] — Aether and AmneziaWG share
     * the SOCKS port and never run at once, so each start
     * must be able to reap the other's orphan. True when
     * the port is free to bind.
     */
    fun reapOrphanAny(
        context: Context, port: Int,
        cores: List<Pair<String, String>>,
    ): Boolean {
        if (!portBound(port)) return true
        for ((name, binary) in cores) {
            if (reapOrphan(context, name, port, binary)) {
                return true
            }
        }
        return !portBound(port)
    }

    /**
     * Reap a recorded orphan for [name]/[port]. True when
     * the port is free to bind; false when an unknown
     * owner holds it.
     */
    fun reapOrphan(
        context: Context, name: String, port: Int,
        binaryName: String,
    ): Boolean {
        if (!portBound(port)) return true
        val recorded = try {
            file(context, name).readText().trim().split(" ")
        } catch (_: Throwable) {
            emptyList()
        }
        val pid = recorded.getOrNull(0)?.toLongOrNull()
        val recordedPort = recorded.getOrNull(2)?.toIntOrNull()
        val recordedBinary = recorded.getOrNull(3)
        if (pid == null || recordedPort != port ||
            recordedBinary != binaryName
        ) {
            DiagLog.log(
                "core port held by unknown owner",
                "core=$name port=$port recorded=$recorded",
            )
            return false
        }
        val cmdline = try {
            File("/proc/$pid/cmdline").readBytes()
                .toString(Charsets.UTF_8)
        } catch (_: Throwable) {
            ""
        }
        if (!cmdline.contains(binaryName)) {
            DiagLog.log(
                "core port held by unknown owner",
                "core=$name port=$port pid=$pid cmdline-mismatch",
            )
            return false
        }
        val recordedTicks = recorded.getOrNull(4)?.toLongOrNull()
        if (recordedTicks != null && recordedTicks != 0L &&
            procStartTicks(pid) != recordedTicks
        ) {
            // Same pid number, different process
            // incarnation: never signal it.
            DiagLog.log(
                "core port held by unknown owner",
                "core=$name port=$port pid=$pid pid-reused",
            )
            return false
        }
        DiagLog.log(
            "reaping orphan core",
            "core=$name pid=$pid port=$port",
        )
        try { Os.kill(pid.toInt(), 15) } catch (_: Throwable) {}
        val deadline = System.currentTimeMillis() + 2_000
        while (System.currentTimeMillis() < deadline &&
            portBound(port)
        ) {
            Thread.sleep(100)
        }
        if (portBound(port)) {
            try { Os.kill(pid.toInt(), 9) } catch (_: Throwable) {}
            Thread.sleep(300)
        }
        val free = !portBound(port)
        if (free) clear(context, name)
        return free
    }
}
