package app.wallweb.vpn

import java.util.Locale

/**
 * Short common country names for UI rows (v0.7.17): provider /
 * Locale names can be long official forms ("United Kingdom of
 * Great Britain and Northern Ireland", "Netherlands (Kingdom
 * of the)") that wrap picker and card rows on a phone. The
 * code is the identity; the name is only a label, so a short
 * common name in the UI language is the honest, readable one.
 */
object CountryNames {

    private val shortEn = mapOf(
        "US" to "United States",
        "GB" to "United Kingdom",
        "NL" to "Netherlands",
        "RU" to "Russia",
        "KR" to "South Korea",
        "KP" to "North Korea",
        "IR" to "Iran",
        "AE" to "UAE",
        "CZ" to "Czechia",
        "VN" to "Vietnam",
        "LA" to "Laos",
        "SY" to "Syria",
        "BO" to "Bolivia",
        "VE" to "Venezuela",
        "MD" to "Moldova",
        "TZ" to "Tanzania",
        "BN" to "Brunei",
        "FM" to "Micronesia",
        "VA" to "Vatican City",
        "PS" to "Palestine",
        "HK" to "Hong Kong",
        "TW" to "Taiwan",
        "MO" to "Macau",
    )

    private val shortFa = mapOf(
        "US" to "آمریکا",
        "GB" to "بریتانیا",
        "NL" to "هلند",
        "RU" to "روسیه",
        "KR" to "کره جنوبی",
        "KP" to "کره شمالی",
        "IR" to "ایران",
        "AE" to "امارات",
        "CZ" to "چک",
        "VN" to "ویتنام",
        "LA" to "لائوس",
        "SY" to "سوریه",
        "BO" to "بولیوی",
        "VE" to "ونزوئلا",
        "MD" to "مولداوی",
        "TZ" to "تانزانیا",
        "BN" to "برونئی",
        "FM" to "میکرونزی",
        "VA" to "واتیکان",
        "PS" to "فلسطین",
        "HK" to "هنگ‌کنگ",
        "TW" to "تایوان",
        "MO" to "ماکائو",
    )

    /** Short display name for [code] in [locale]; never blank. */
    fun shortName(code: String?, locale: Locale): String {
        val cc = code?.uppercase()?.takeIf { it.length == 2 }
            ?: return code ?: ""
        val map = if (locale.language == "fa") shortFa else shortEn
        map[cc]?.let { return it }
        val display = try {
            Locale("", cc).getDisplayCountry(locale)
        } catch (_: Throwable) {
            ""
        }
        // Drop parenthetical qualifiers ("Netherlands
        // (Kingdom of the)") and comma tails.
        val cleaned = display
            .substringBefore(" (")
            .substringBefore(",")
            .trim()
        return cleaned.ifBlank { cc }
    }
}
