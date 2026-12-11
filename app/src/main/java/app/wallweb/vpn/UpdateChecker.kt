package app.wallweb.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Checks GitHub Releases for a newer WallWeb version.
 * Distribution is GitHub + Telegram (no Play Store), so in-app update
 * checking is the update mechanism.
 */
object UpdateChecker {

    sealed class Result {
        data class UpToDate(val currentVersion: String) : Result()
        data class UpdateAvailable(
            val latestVersion: String,
            val downloadUrl: String?,
            val releaseUrl: String?,
        ) : Result()
        data class Failed(val reason: String) : Result()
    }

    suspend fun check(currentVersion: String): Result = withContext(Dispatchers.IO) {
        try {
            val url = URL("https://api.github.com/repos/${Config.GITHUB_REPO}/releases/latest")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "WallWeb-Android")
            }
            val code = conn.responseCode
            if (code != 200) {
                return@withContext Result.Failed("HTTP $code")
            }
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val json = JSONObject(body)
            val tag = json.optString("tag_name").removePrefix("v").trim()
            if (tag.isEmpty()) return@withContext Result.Failed("no tag")

            var apkUrl: String? = null
            val assets = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name")
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        apkUrl = asset.optString("browser_download_url").ifEmpty { null }
                        break
                    }
                }
            }
            val releaseUrl = json.optString("html_url").ifEmpty { null }

            if (isNewer(tag, currentVersion)) {
                Result.UpdateAvailable(tag, apkUrl, releaseUrl)
            } else {
                Result.UpToDate(currentVersion)
            }
        } catch (e: Exception) {
            Result.Failed(e.message ?: e.javaClass.simpleName)
        }
    }

    /** Numeric dotted-version compare: "0.2.0" > "0.1.9". */
    internal fun isNewer(latest: String, current: String): Boolean {
        val l = latest.split(".").map { it.takeWhile { c -> c.isDigit() }.toIntOrNull() ?: 0 }
        val c = current.split(".").map { it.takeWhile { c -> c.isDigit() }.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(l.size, c.size)) {
            val lv = l.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (lv != cv) return lv > cv
        }
        return false
    }
}
