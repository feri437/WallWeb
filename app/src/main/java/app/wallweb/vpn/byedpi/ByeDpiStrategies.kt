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

    /**
     * Community presets (ByeByeDPI-style); the prober
     * validates per network. Round 2 (2026-12-12) adds
     * NoDPI/SpoofDPI-family techniques in ciadpi form:
     * fake SNI, fake-TLS randomization, TLS-record
     * fragmentation, SNI split+disorder, OOB at the SNI,
     * multi-fragment ClientHello, drop-SACK. Still light
     * mode: no foreign exit, IP unchanged — labelled so.
     */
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
        // Fake SNI in the fake ClientHello (NoDPI-style).
        "-f1 -nwww.google.com -Ar -o5 -At -f-1 -r1+s -As",
        // Randomized fake TLS (SpoofDPI-style).
        "-f1 -Qrand -Ar -o5 -At -f-1 -r1+s -As",
        // TLS-record fragmentation + split at SNI.
        "--tlsrec 1+s --split 1+s --disorder 1 --auto=torst",
        // Split + disorder exactly at the SNI.
        "-s1+s -d1+s -Ar -o5 -At -f-1 -r1+s -As",
        // OOB + disorder-OOB at the SNI.
        "-o1+s -q1+s -Ar -o5 -At -f-1 -r1+s -As",
        // Multi-fragment ClientHello head.
        "-s1 -s2+s -s3+s -Ar -f-1 -t5 -r1+s -As",
        // Disorder + low-TTL fake.
        "-d1 -f1 -t3 -Ar -o5 -At -f-1 -r1+s -As",
        // MD5-signature fake + SNI split (was mislabelled
        // drop-sack; -S is md5sig, -Y is drop-sack).
        "-S -s1+s -Ar -o5 -At -f-1 -r1+s -As",
        // Direct (non-auto) desync, v0.7.45: auto-group
        // presets only reach their strong groups after a
        // trigger + reconnect, which a short probe may
        // never wait for. These apply full desync on the
        // first connection. NOTE: the remote
        // byedpi-strategies.json overrides this bundled
        // list on phones — it must be updated to match.
        // Fake + MD5sig + TLS-record split (ciadpi's own
        // Linux-optimal combination).
        "-f-1 -S -r1+s",
        "-d1 -f-1 -S",
        // Split + OOB + TLS-record, all at the SNI.
        "-s1+s -o1+s -r1+s",
        // Low-TTL fakes: on a mobile carrier the DPI may
        // sit 1-3 hops away; ttl 7/8 fakes can reach the
        // server and poison the real ClientHello.
        "-f-1 -t2",
        "-f-1 -t4 -r1+s",
        // True drop-SACK + SNI split.
        "-Y -s1+s -Ar -o5 -At -f-1 -r1+s -As",
        // Fragment+fake (F&F) direct: split at the
        // SNI + fake + TLS-record split. The
        // Irancell-prioritized family (Patt tips);
        // no bundled preset had split+fake in its
        // primary section before this one.
        "-s1+s -f-1 -r1+s",
        // Direct OOB family (2026-12-13, MCI log:
        // YouTube passed, Telegram never did): pure
        // OOB/disorder-OOB at the SNI with no auto
        // group to wait for — the MCI-prioritized
        // technique applied on the first connection,
        // plus OOB+TLS-record and disorder+OOB mixes
        // no preset combined directly.
        "-o1+s -r1+s",
        "-q1+s -o1+s",
        "-d1+s -o1+s -r1+s",
        // Direct fake-SNI + MD5sig + TLS-record: the
        // fake ClientHello carries an allowed SNI and
        // cannot be accepted by the server.
        "-f-1 -nwww.google.com -S -r1+s",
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

    /**
     * Fetch remote list, cache on success. Blocking — IO.
     * Cache TTL 24 h (v0.7.23): every connect used to
     * re-download the strategy list; a fresh cache is
     * used as-is.
     */
    fun refresh(context: Context): List<String> {
        val cacheFile = File(context.filesDir, CACHE_FILE)
        if (cacheFile.exists() &&
            System.currentTimeMillis() -
            cacheFile.lastModified() in 0 until
            24L * 60 * 60 * 1000
        ) {
            return cached(context)
        }
        return try {
            val conn = URL(REMOTE_URL).openConnection() as HttpURLConnection
            conn.connectTimeout = 10_000
            conn.readTimeout = 10_000
            conn.setRequestProperty("User-Agent", "WallWeb")
            // v0.7.31: a 404 body used to parse to empty and
            // never start the cache TTL, so every connect
            // re-fetched. Non-200 = negative-cache 24 h.
            if (conn.responseCode != 200) {
                // Keep last-good JSON, only refresh TTL.
                if (cacheFile.exists()) {
                    cacheFile.setLastModified(
                        System.currentTimeMillis(),
                    )
                } else {
                    cacheFile.writeText("[]")
                }
                return cached(context)
            }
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
                // Negative cache: keep bundled, retry tomorrow.
                // Keep last-good JSON, only refresh TTL.
                if (cacheFile.exists()) {
                    cacheFile.setLastModified(
                        System.currentTimeMillis(),
                    )
                } else {
                    cacheFile.writeText("[]")
                }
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
    // Names verified against ciadpi 17.3's option table
    // (cores audit PART B): there is NO --timeout (it made
    // ciadpi exit "unrecognized option", wasting a probe
    // slot); the real flags are --tcp-timeout/-T and
    // --tls-timeout/-W, and -W was missing here entirely.
    private val allowedLong = setOf(
        "split", "disorder", "oob", "disoob", "fake", "ttl", "tlsrec",
        "auto", "auto-mode", "cache-ttl", "tcp-timeout",
        "tls-timeout", "proto", "pf",
        "round", "md5sig", "fake-offset", "oob-data", "fake-sni",
        "fake-tls-mod", "mod-http", "tlsminor", "udp-fake",
        "drop-sack", "def-ttl",
    )
    private val allowedShort = setOf(
        's', 'd', 'o', 'q', 'f', 't', 'r', 'A', 'L', 'u', 'T', 'W',
        'K', 'V', 'R', 'S', 'O', 'e', 'n', 'Q', 'M', 'm', 'a', 'Y',
        'g',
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
        var valueFor = ""
        for (token in tokens) {
            if (expectValue) {
                // Value validation per flag (v0.7.23):
                // numeric flags get numeric caps (a
                // --timeout 999999 or --ttl 999999 from a
                // compromised list must not hang/poison
                // the probe), name flags get charset
                // caps, paths/flag-smuggling rejected.
                if (!isAllowedValue(valueFor, token)) {
                    return false
                }
                expectValue = false
                valueFor = ""
                continue
            }
            when {
                token.startsWith("--") -> {
                    val name = token.substring(2).substringBefore('=')
                    if (name !in allowedLong) return false
                    if ('=' in token) {
                        if (!isAllowedValue(
                                name,
                                token.substringAfter('='),
                            )
                        ) {
                            return false
                        }
                    }
                    expectValue = '=' !in token && name !in noValueLong
                    valueFor = name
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
                        // Attached value validated by the same
                        // per-flag grammar as a separate token
                        // (PART B: the old numeric-only regex
                        // rejected -nexample.com, -Kth,
                        // -s1:2:3+se and every other non-numeric
                        // attached form ciadpi accepts).
                        val attached = token.substring(2)
                        if (!isAllowedValue(
                                flag.toString(), attached,
                            )
                        ) {
                            return false
                        }
                    }
                    expectValue = token.length == 2 &&
                        flag !in noValueShort
                    valueFor = flag.toString()
                    if (token.contains('/')) return false
                }
                else -> return false
            }
        }
        return !expectValue
    }

    /**
     * Per-flag value rules (v0.7.23, grammar corrected in
     * cores audit PART B against ciadpi 17.3 main.c).
     * [flag] is the long name or single short-flag letter.
     * Short and long spellings of one flag share one rule:
     * before, e.g. -n/-K/-e/-Q/-M/-L fell into the numeric
     * bucket (always rejected with a real value) while
     * -u/-m/-g/-a were uncapped 6-digit numbers ciadpi
     * then refused or abused.
     */
    private fun isAllowedValue(
        flag: String, value: String,
    ): Boolean {
        if (value.isEmpty() || value.length > 64) return false
        if (value.contains('/') || value.contains('\\')) {
            return false
        }
        fun intIn(range: IntRange): Boolean =
            value.toIntOrNull()?.let { it in range } == true
        // ciadpi pos_t: offset[:repeats:skip][+flag[flag2]]
        // flag letters s/h/n then e/m/r/s (parse_offset).
        val pos = Regex(
            "-?\\d{1,6}(:\\d{1,4}(:\\d{1,4})?)?" +
                "(\\+[shn][emrs]?)?",
        )
        // Letter-list flags (-A/-L/-K/-M): comma-separated
        // single letters, or the documented word forms
        // (ciadpi reads the first letter of each item).
        fun letters(allowed: String, words: Set<String>): Boolean =
            value.split(",").all { item ->
                (item.length == 1 && item[0] in allowed) ||
                    item in words
            }
        return when (flag) {
            // -T s[:bytes], -W s[:count[:bytes]]; seconds
            // capped so a remote list cannot stall probes.
            "tcp-timeout", "T" -> value.matches(
                Regex("\\d{1,2}(:\\d{1,7})?"),
            ) && value.substringBefore(':').toInt() in 1..30
            "tls-timeout", "W" -> value.matches(
                Regex("\\d{1,2}(:\\d{1,4}(:\\d{1,7})?)?"),
            ) && value.substringBefore(':').toInt() in 1..30
            "ttl", "t", "def-ttl", "g" -> intIn(1..255)
            "cache-ttl", "u" -> intIn(1..86_400)
            // ciadpi accepts 1..255; real TLS minors are
            // 0..4, anything else is a broken strategy.
            "tlsminor", "m" -> intIn(0..4)
            "udp-fake", "a" -> intIn(0..64)
            "split", "disorder", "oob", "disoob", "fake",
            "tlsrec", "fake-offset",
            "s", "d", "o", "q", "f", "r", "O" ->
                value.matches(pos)
            // -V port[-port], -R round[-round].
            "pf", "V" -> value.split("-").let { parts ->
                parts.size in 1..2 && parts.all {
                    it.toIntOrNull()?.let { p -> p in 1..65535 } ?: false
                }
            }
            "round", "R" -> value.split("-").let { parts ->
                parts.size in 1..2 && parts.all {
                    it.toIntOrNull()?.let { p -> p in 1..10_000 } ?: false
                }
            }
            "auto", "A" -> letters(
                "trsnc",
                setOf("torst", "redirect", "ssl_err", "none", "conn"),
            )
            "auto-mode", "L" -> letters(
                "son", setOf("swop", "onreconn", "noreconn"),
            )
            // -K takes letters t/h/u/i, NOT words: the old
            // tcp|udp|http|tls rule silently meant "t" only
            // (ciadpi reads the first letter per item).
            "proto", "K" -> letters("thui", emptySet())
            "mod-http", "M" -> letters(
                "hdr", setOf("hcsmix", "dcsmix", "rmspace"),
            )
            // -Q rand/orig/msize=<int>, comma-separated.
            "fake-tls-mod", "Q" -> value.split(",").all { item ->
                item in setOf("rand", "orig", "r", "o") ||
                    item.matches(Regex("msize=\\d{1,6}"))
            }
            // -e is ONE OOB character.
            "oob-data", "e" -> value.length == 1 &&
                value[0].code in 33..126
            "fake-sni", "n" -> value.matches(
                Regex(
                    "[A-Za-z0-9*?#]([A-Za-z0-9*?#-]{0,61}" +
                        "[A-Za-z0-9*?#])?" +
                        "(\\.[A-Za-z0-9*?#]([A-Za-z0-9*?#-]{0,61}" +
                        "[A-Za-z0-9*?#])?)*",
                ),
            )
            else -> false
        }
    }

    private fun parse(json: String): List<String> {
        val array = JSONArray(json)
        // Remote list is untrusted input: cap count and keep only
        // allowlisted desync strategies (see isAllowedStrategy).
        return (0 until minOf(array.length(), 32)).mapNotNull { i ->
            array.optString(i).takeIf { isAllowedStrategy(it) }
        }
    }

    /** Split a strategy string into argv (no quoting support needed). */
    fun argv(strategy: String): List<String> =
        strategy.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
}
