package app.wallweb.vpn.byedpi

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import org.json.JSONArray
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * ByeDPI (ciadpi, MIT) light mode: DPI desync strategies, probed on the
 * user's own network. Honest label: opportunistic light mode — it does not
 * change the user's IP and may not work at all on some networks (2026
 * evidence: ClientHello fragmentation is dropped in Iran). Fail-through to
 * Aether when no strategy passes.
 *
 * Strategy list is remotely updatable: a JSON array of ciadpi argument
 * strings in the project repo; last good list is cached on disk, bundled
 * presets are the fallback.
 */
object ByeDpiStrategies {

    private const val TAG = "ByeDpiStrategies"
    private const val CACHE_FILE = "byedpi-strategies.json"
    private val REMOTE_URL =
        "https://raw.githubusercontent.com/${Config.GITHUB_REPO}/main/byedpi-strategies.json"

    /** Community presets (ByeByeDPI-style); the prober validates per network. */
    val bundled: List<String> = listOf(
        "-s0 -o1 -Ar -o5 -At -f-1 -r1+s -As",
        "-s1 -q1 -Ar -s5 -o5+s -At -f-1 -r1+s -As",
        "-o1 -Ar -o5 -At -f-1 -r1+s -As",
        "-s1 -o1 -Ar -o5 -At -d1 -f-1 -r1+s -As",
        "-s6 -o1 -Ar -o5 -At -f-1 -r1+s -As",
        "--disorder 1 --auto=torst --tlsrec 1+s",
        "-s1 -s3+s -s6+s -s9+s -s12+s -s15+s -s18+s -s21+s -As",
        "-f-1 -t7 -r1+s -As",
        "-s2 -o2 -Ar -o5 -At -f-1 -r1+s -As",
        "-d3 -f-1 -r1+s -As",
    )

    fun cached(context: Context): List<String> {
        val file = File(context.filesDir, CACHE_FILE)
        if (!file.exists()) return bundled
        return try {
            parse(file.readText()).ifEmpty { bundled }
        } catch (e: Exception) {
            bundled
        }
    }

    /** Fetch remote list, cache on success. Blocking — IO dispatcher. */
    fun refresh(context: Context): List<String> {
        return try {
            val conn = URL(REMOTE_URL).openConnection() as HttpURLConnection
            conn.connectTimeout = 10_000
            conn.readTimeout = 10_000
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            val list = parse(text)
            if (list.isNotEmpty()) {
                File(context.filesDir, CACHE_FILE).writeText(text)
                list
            } else {
                cached(context)
            }
        } catch (e: Exception) {
            Log.d(TAG, "strategy refresh failed: ${e.message}")
            cached(context)
        }
    }

    private fun parse(json: String): List<String> {
        val array = JSONArray(json)
        // Remote list is untrusted input: cap count/length and reject
        // listen-address/port overrides (-i/-p/--ip/--port) that could
        // expose the SOCKS listener on the LAN (v0.3.8 audit).
        return (0 until minOf(array.length(), 24)).mapNotNull { i ->
            array.optString(i).takeIf { s ->
                s.isNotBlank() && s.length <= 200 &&
                    argv(s).none {
                        it == "-i" || it == "-p" ||
                            it.startsWith("--ip") || it.startsWith("--port") ||
                            it.startsWith("-i") && it.length > 2 ||
                            it.startsWith("-p") && it.length > 2
                    }
            }
        }
    }

    /** Split a strategy string into argv (no quoting support needed). */
    fun argv(strategy: String): List<String> =
        strategy.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
}
