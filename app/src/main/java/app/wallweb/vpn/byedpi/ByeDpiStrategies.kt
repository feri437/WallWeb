package app.wallweb.vpn.byedpi

import android.content.Context
import android.util.Log
import app.wallweb.vpn.Config
import app.wallweb.vpn.HttpBody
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
            // Watchdog at the 10 s deadline (v0.7.6)
            // covers connect+headers+body.
            val deadlineMs =
                System.currentTimeMillis() + 10_000
            val text = HttpBody.withDeadline(
                conn, deadlineMs,
            ) {
                HttpBody.readText(
                    conn, deadlineMs, 256 * 1024,
                )
            } ?: return cached(context)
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

    // Desync-only allowlist for remote strategies (audit): the old
    // denylist only blocked -i/-p, leaving daemon (-D), pidfile
    // (-w), cache-dump file (-y), hosts/ipset/fake-data files
    // (-H/-j/-l), transparent mode (-E) and every other ciadpi
    // flag reachable from a compromised/mirrored strategy list.
    // Only desync flags (and their plain values) may pass; listen,
    // daemon, file and connection flags are all rejected.
    private val allowedLong = setOf(
        "split", "disorder", "oob", "disoob", "fake", "ttl", "tlsrec",
        "auto", "auto-mode", "cache-ttl", "timeout", "proto", "pf",
        "round", "md5sig", "fake-offset", "oob-data", "fake-sni",
        "fake-tls-mod", "mod-http", "tlsminor", "udp-fake",
        "drop-sack", "def-ttl",
    )
    private val allowedShort = setOf(
        's', 'd', 'o', 'q', 'f', 't', 'r', 'A', 'L', 'u', 'T', 'K',
        'V', 'R', 'S', 'O', 'e', 'n', 'Q', 'M', 'm', 'a', 'Y', 'g',
    )
    // Short flags that take no value; the next token must be a flag.
    private val noValueShort = setOf('S', 'Y')
    private val noValueLong = setOf("md5sig", "drop-sack")

    /** True only for a pure desync strategy (see allowlist above). */
    fun isAllowedStrategy(strategy: String): Boolean {
        if (strategy.isBlank() || strategy.length > 200) return false
        val tokens = argv(strategy)
        if (tokens.isEmpty()) return false
        var expectValue = false
        for (token in tokens) {
            if (expectValue) {
                // Plain value only: no paths, no flag smuggling.
                // A leading '-' is allowed only for negative numbers
                // (e.g. --fake -1).
                if (token.contains('/') || token.contains('\\')) {
                    return false
                }
                if (token.startsWith("-") &&
                    token.drop(1).toDoubleOrNull() == null
                ) {
                    return false
                }
                expectValue = false
                continue
            }
            when {
                token.startsWith("--") -> {
                    val name = token.substring(2).substringBefore('=')
                    if (name !in allowedLong) return false
                    expectValue = '=' !in token && name !in noValueLong
                }
                token.startsWith("-") && token.length >= 2 -> {
                    val flag = token[1]
                    if (flag !in allowedShort) return false
                    // Attached value (-s1, -Ar) or separate next token.
                    // v0.7.20 audit: ciadpi getopt clusters short
                    // flags (-SD = -S -D daemon); reject clustered
                    // no-value flags and non-numeric attached
                    // values so disallowed flags cannot smuggle.
                    if (flag in noValueShort && token.length > 2) {
                        return false
                    }
                    if (token.length > 2) {
                        val attached = token.substring(2)
                        val okAttached = attached.matches(
                            Regex("-?\\d+(\\+\\w)?|[rts]"),
                        )
                        if (!okAttached) return false
                    }
                    expectValue = token.length == 2 &&
                        flag !in noValueShort
                    if (token.contains('/')) return false
                }
                else -> return false
            }
        }
        return !expectValue
    }

    private fun parse(json: String): List<String> {
        val array = JSONArray(json)
        // Remote list is untrusted input: cap count and keep only
        // allowlisted desync strategies (see isAllowedStrategy).
        return (0 until minOf(array.length(), 24)).mapNotNull { i ->
            array.optString(i).takeIf { isAllowedStrategy(it) }
        }
    }

    /** Split a strategy string into argv (no quoting support needed). */
    fun argv(strategy: String): List<String> =
        strategy.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
}
