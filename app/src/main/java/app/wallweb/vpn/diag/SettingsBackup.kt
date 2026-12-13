package app.wallweb.vpn.diag

import android.content.Context
import android.content.SharedPreferences
import app.wallweb.vpn.ExitPolicy
import app.wallweb.vpn.Locations
import app.wallweb.vpn.Prefs
import app.wallweb.vpn.dns.DnsServices
import org.json.JSONArray
import org.json.JSONObject

/**
 * Settings backup: export/import of USER SETTINGS ONLY,
 * as JSON the user copies/shares and pastes back.
 *
 * Strict allowlist, both directions. Export reads the
 * "wallweb" preferences but emits only [ALLOWLIST] keys
 * whose stored value passes the same validation import
 * applies; everything else in the file — connection
 * history/failures, learned best/strategy/endpoint
 * memory, cert pins, presence ids, persisted/pending
 * session (embeds a config key), pinned-config ids,
 * smart/proof/burnt/rotation learning — can never leave
 * through a backup, and a hand-crafted backup can never
 * write it back. No tokens, keys, passwords or config
 * links exist in the allowlist at all.
 *
 * Export emits every allowlisted key with its
 * effective value (defaults explicit), so import is a
 * faithful restore; keys absent from an old backup
 * keep their current value, JSON null clears a pin.
 * Unknown keys are ignored (counted), known keys with
 * an invalid value are skipped (counted), and nothing
 * is applied until the user confirms the parsed counts.
 */
object SettingsBackup {

    const val FORMAT_APP = "wallweb"
    const val FORMAT_VERSION = 1

    /** Clipboard payload cap: a settings backup is ~1 KB;
     *  anything huge is not one. */
    const val MAX_IMPORT_CHARS = 262_144

    private const val PREFS_NAME = "wallweb"
    private const val MAX_PACKAGES = 500

    private val PACKAGE_NAME = Regex(
        "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+",
    )

    /** One allowlisted setting and how its value is
     *  validated/normalized. [validate] returns the
     *  value to store (String/Boolean/List<String>), or
     *  null when invalid; JSON null is handled by the
     *  caller for [nullable] pins. */
    private class Spec(
        val key: String,
        val nullable: Boolean = false,
        val validate: (Any?) -> Any?,
    )

    private fun enumSpec(
        key: String,
        values: Set<String>,
    ) = Spec(key) { raw ->
        (raw as? String)?.takeIf { it in values }
    }

    private fun boolSpec(key: String) = Spec(key) { raw ->
        raw as? Boolean
    }

    /** Country pin: ISO code, RU/CN never (ExitPolicy),
     *  IR only where the picker allows it — mirroring
     *  Prefs.countryPin so an import cannot smuggle a
     *  pin the UI would never offer. */
    private fun countrySpec(
        key: String,
        allowIr: Boolean = false,
    ) = Spec(key, nullable = true) { raw ->
        ExitPolicy.normalize(raw as? String)
            ?.takeUnless {
                (!allowIr && it == "IR") ||
                    ExitPolicy.isExcluded(it)
            }
    }

    private fun packageListSpec(key: String) = Spec(key) { raw ->
        val items: List<Any?> = when (raw) {
            is JSONArray -> List(raw.length()) { raw.opt(it) }
            // Stored form in prefs is a JSON-array string.
            is String -> try {
                val array = JSONArray(raw)
                List(array.length()) { array.opt(it) }
            } catch (_: Throwable) {
                return@Spec null
            }
            else -> return@Spec null
        }
        if (items.size > MAX_PACKAGES) return@Spec null
        val clean = items.map { item ->
            (item as? String)
                ?.takeIf {
                    it.length in 3..256 &&
                        PACKAGE_NAME.matches(it)
                }
                ?: return@Spec null
        }
        clean.distinct().sorted()
    }

    private val ALLOWLIST: List<Spec> = listOf(
        enumSpec(
            "theme_mode",
            setOf("system", "light", "dark", "amoled"),
        ),
        enumSpec("warp_mode", setOf("auto", "wg", "masque")),
        enumSpec(
            "tor_transport",
            setOf(
                "auto", "webtunnel", "obfs4", "snowflake",
                "meek_lite", "dnstt",
            ),
        ),
        // Selected method/location: only ids the methods
        // list actually offers (psiphon is unavailable).
        Spec("location") { raw ->
            (raw as? String)?.takeIf { id ->
                Locations.all.any { it.id == id && it.available }
            }
        },
        Spec("dns_service") { raw ->
            (raw as? String)?.takeIf { id ->
                id == DnsServices.AUTO_ID ||
                    DnsServices.byId(id) != null
            }
        },
        enumSpec(
            "split_tunnel_mode",
            setOf("all", "bypass", "only"),
        ),
        packageListSpec("split_tunnel_bypass_apps"),
        packageListSpec("split_tunnel_only_apps"),
        countrySpec("vpngate_country", allowIr = true),
        countrySpec("tor_exit_country", allowIr = true),
        countrySpec("chain_country"),
        countrySpec("config_country"),
        countrySpec("target_country", allowIr = true),
        countrySpec("vpnbook_country"),
        boolSpec("presence_enabled"),
        boolSpec("smart_auto_switch"),
        boolSpec("smart_network_reconnect"),
        boolSpec("ask_after_test"),
        boolSpec("battery_aware"),
        boolSpec("battery_profile"),
        boolSpec("kill_switch"),
        boolSpec("smart_routing"),
        boolSpec("byedpi_enabled"),
        boolSpec("config_chain_enabled"),
    )

    /** Allowlisted keys, for tests/diagnostics. */
    val allowlistKeys: List<String> = ALLOWLIST.map { it.key }

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(
            PREFS_NAME, Context.MODE_PRIVATE,
        )

    /**
     * Backup JSON for the current settings. Only
     * allowlisted keys present in prefs AND valid are
     * emitted, in allowlist order; a corrupt stored
     * value is dropped, never exported raw.
     */
    fun exportJson(context: Context): String {
        val stored = prefs(context).all
        val settings = JSONObject()
        // Faithful restore (audit): export EVERY
        // allowlisted key with its effective value —
        // absent/corrupt stored values export the
        // default (null for country pins), so import
        // overwrites non-defaults on the target instead
        // of merging with them.
        val defaults: Map<String, Any?> = mapOf(
            "theme_mode" to "system",
            "warp_mode" to "auto",
            "tor_transport" to "auto",
            "location" to "auto",
            "dns_service" to "auto",
            "split_tunnel_mode" to "all",
            "split_tunnel_bypass_apps" to emptyList<String>(),
            "split_tunnel_only_apps" to emptyList<String>(),
            "presence_enabled" to true,
            "smart_auto_switch" to true,
            "smart_network_reconnect" to true,
            "ask_after_test" to false,
            "battery_aware" to true,
            "battery_profile" to false,
            "kill_switch" to true,
            "smart_routing" to true,
            "byedpi_enabled" to false,
            "config_chain_enabled" to false,
        )
        for (spec in ALLOWLIST) {
            val value = if (stored.containsKey(spec.key)) {
                spec.validate(stored[spec.key])
                    ?: defaults[spec.key]
            } else {
                defaults[spec.key]
            }
            settings.put(
                spec.key,
                when {
                    value == null -> JSONObject.NULL
                    value is List<*> -> JSONArray(value)
                    else -> value
                },
            )
        }
        return JSONObject()
            .put("app", FORMAT_APP)
            .put("version", FORMAT_VERSION)
            .put("settings", settings)
            .toString(2)
    }

    enum class ParseError {
        EMPTY, TOO_LARGE, NOT_JSON, NOT_WALLWEB,
        UNSUPPORTED_VERSION, NO_SETTINGS, NOTHING_VALID,
    }

    class Parsed(
        /** key -> value to store; null value = clear key. */
        val values: Map<String, Any?>,
        val unknownKeys: Int,
        val invalidKeys: Int,
    )

    sealed interface ParseResult {
        data class Ok(val parsed: Parsed) : ParseResult
        data class Err(val error: ParseError) : ParseResult
    }

    /** Parse + validate clipboard text. Applies nothing. */
    fun parse(text: String?): ParseResult {
        val raw = text?.trim().orEmpty()
        if (raw.isEmpty()) {
            return ParseResult.Err(ParseError.EMPTY)
        }
        if (raw.length > MAX_IMPORT_CHARS) {
            return ParseResult.Err(ParseError.TOO_LARGE)
        }
        val root = try {
            JSONObject(raw)
        } catch (_: Throwable) {
            return ParseResult.Err(ParseError.NOT_JSON)
        }
        if (root.optString("app") != FORMAT_APP) {
            return ParseResult.Err(ParseError.NOT_WALLWEB)
        }
        // Version must be a plain integer we understand;
        // a newer backup is refused whole, never
        // half-applied under old rules.
        val version = root.opt("version")
        if (version !is Int || version < 1) {
            return ParseResult.Err(
                ParseError.UNSUPPORTED_VERSION,
            )
        }
        if (version > FORMAT_VERSION) {
            return ParseResult.Err(
                ParseError.UNSUPPORTED_VERSION,
            )
        }
        val settings = root.optJSONObject("settings")
            ?: return ParseResult.Err(ParseError.NO_SETTINGS)
        val specs = ALLOWLIST.associateBy { it.key }
        val values = linkedMapOf<String, Any?>()
        var unknown = 0
        var invalid = 0
        val keys = settings.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val spec = specs[key]
            if (spec == null) {
                unknown++
                continue
            }
            val rawValue = settings.opt(key)
            if (rawValue == null ||
                rawValue == JSONObject.NULL
            ) {
                if (spec.nullable) {
                    values[key] = null
                } else {
                    invalid++
                }
                continue
            }
            val value = spec.validate(rawValue)
            if (value == null) {
                invalid++
            } else {
                values[key] = value
            }
        }
        if (values.isEmpty()) {
            return ParseResult.Err(ParseError.NOTHING_VALID)
        }
        return ParseResult.Ok(
            Parsed(values, unknown, invalid),
        )
    }

    /**
     * Apply a confirmed [Parsed] backup. Writes only
     * its (already allowlisted+validated) keys, in one
     * editor commit. Returns keys written/cleared.
     */
    fun apply(context: Context, parsed: Parsed): Int {
        val editor = prefs(context).edit()
        var applied = 0
        for ((key, value) in parsed.values) {
            when (value) {
                null -> editor.remove(key)
                is Boolean -> editor.putBoolean(key, value)
                is String -> editor.putString(key, value)
                is List<*> -> editor.putString(
                    key, JSONArray(value).toString(),
                )
                else -> continue
            }
            applied++
        }
        // Selection consistency (Prefs.selectLocation):
        // a backup carrying a location but no chain flag
        // derives the flag, so Configs/Home cannot
        // disagree after import.
        val location = parsed.values["location"] as? String
        if (location != null &&
            "config_chain_enabled" !in parsed.values
        ) {
            editor.putBoolean(
                "config_chain_enabled", location == "chain",
            )
        }
        editor.commit()
        if ("theme_mode" in parsed.values) {
            Prefs.applyThemeMode()
        }
        return applied
    }
}
