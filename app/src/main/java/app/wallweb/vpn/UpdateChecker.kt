package app.wallweb.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Checks GitHub Releases for a newer WallWeb version.
 * Distribution is GitHub + Telegram (no Play Store), so in-app update
 * checking is the update mechanism.
 *
 * Prerelease policy: stable installs are never offered a prerelease
 * (tag like "0.7.0-beta" or GitHub's prerelease flag); an install that
 * is itself a prerelease may be offered newer prereleases too.
 */
object UpdateChecker {

    sealed class Result {
        data class UpToDate(
            val currentVersion: String,
            val latestPublished: String,
        ) : Result()
        data class UpdateAvailable(
            val latestVersion: String,
            val downloadUrl: String?,
            val releaseUrl: String?,
        ) : Result()
        data class Failed(val reason: String) : Result()
    }

    suspend fun check(currentVersion: String): Result = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            // List (not /latest) so prerelease filtering is ours:
            // /latest silently hides prereleases even from prerelease
            // installs, and a prerelease tag must never be offered to
            // a stable install.
            val url = URL(
                "https://api.github.com/repos/${Config.GITHUB_REPO}" +
                    "/releases?per_page=20",
            )
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "WallWeb-Android")
            }
            // One 10 s total deadline (v0.7.6): the
            // watchdog disconnects at it, covering
            // connect+headers+body — each phase used
            // to get its own 10 s.
            val deadlineMs =
                System.currentTimeMillis() + 10_000
            val body = HttpBody.withDeadline(
                conn!!, deadlineMs,
            ) {
                val code = conn!!.responseCode
                if (code != 200) {
                    return@withContext Result.Failed(
                        if (code == 404) {
                            "not published yet"
                        } else {
                            "HTTP $code"
                        },
                    )
                }
                HttpBody.readText(
                    conn!!, deadlineMs, 1024 * 1024,
                )
            } ?: return@withContext Result.Failed("body cut")
            currentCoroutineContext().ensureActive()
            val releases = JSONArray(body)
            val currentIsPrerelease = isPrereleaseTag(currentVersion)
            var chosen: JSONObject? = null
            var chosenTag = ""
            for (i in 0 until releases.length()) {
                val release = releases.optJSONObject(i) ?: continue
                if (release.optBoolean("draft")) continue
                val tag = release.optString("tag_name")
                    .removePrefix("v").trim()
                // Numeric dotted core only: a tag like
                // "release-2026" parsed as version
                // 0.2026 and was offered as an update
                // forever.
                if (!tag.matches(
                        Regex("""\d+(\.\d+)*(-.+)?"""),
                    )
                ) {
                    continue
                }
                val prerelease = release.optBoolean("prerelease") ||
                    isPrereleaseTag(tag)
                if (prerelease && !currentIsPrerelease) continue
                // Pick the MAXIMUM eligible version
                // (v0.7.8), not the first listed: GitHub
                // order is by creation date, so a hotfix
                // on an old line (0.7.1 after 0.8.0-beta)
                // or a re-published release could shadow
                // the real newest.
                if (chosen == null ||
                    compareVersions(tag, chosenTag) > 0
                ) {
                    chosen = release
                    chosenTag = tag
                }
            }
            // Empty / all-ineligible release list (v0.7.9)
            // is NOT proof of being up to date: a repo with
            // no releases (or only drafts/prereleases for a
            // stable install) used to report UpToDate.
            val json = chosen
                ?: return@withContext Result.Failed("no releases")

            // Host allowlist + ABI-matched asset
            // (v0.7.23 M8): a tampered/compromised API
            // answer must not point the download button
            // at an arbitrary host, and an arm64 phone
            // must not get the armeabi build.
            val apkCandidates = mutableListOf<Pair<String, String>>()
            val assets = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name")
                    val url = asset.optString("browser_download_url")
                    if (name.endsWith(".apk", ignoreCase = true) &&
                        isAllowedUpdateUrl(url)
                    ) {
                        apkCandidates += name.lowercase() to url
                    }
                }
            }
            val abis = android.os.Build.SUPPORTED_ABIS
                .map { it.lowercase() }
            // A debug APK in the release assets must
            // not win over the release build.
            val releaseApks = apkCandidates.filter {
                "debug" !in it.first
            }.ifEmpty { apkCandidates }
            val apkUrl = pickApkUrl(releaseApks, abis)
            val releaseUrl = json.optString("html_url")
                .ifEmpty { null }
                ?.takeIf { isAllowedUpdateUrl(it) }

            if (isNewer(chosenTag, currentVersion)) {
                Result.UpdateAvailable(chosenTag, apkUrl, releaseUrl)
            } else {
                Result.UpToDate(currentVersion, chosenTag)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.Failed(e.message ?: e.javaClass.simpleName)
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Pick the APK for this device (v1.0.3). Release
     * assets are named universal/arm64/arm32, while
     * Android ABIs are arm64-v8a/armeabi-v7a — the old
     * substring match missed both, and its fallback
     * could hand an arm64 phone the arm32 APK (first
     * asset alphabetically). Exact arch first, then
     * universal/no-arch, never another arch.
     */
    internal fun pickApkUrl(
        candidates: List<Pair<String, String>>,
        abis: List<String>,
    ): String? {
        fun archOf(name: String): String? = when {
            "arm64" in name -> "arm64"
            "armeabi" in name || "arm32" in name -> "arm32"
            "x86_64" in name -> "x86_64"
            "x86" in name -> "x86"
            else -> null
        }
        for (abi in abis) {
            val want = when {
                abi.startsWith("arm64") -> "arm64"
                abi.startsWith("armeabi") -> "arm32"
                abi == "x86_64" -> "x86_64"
                abi.startsWith("x86") -> "x86"
                else -> continue
            }
            candidates.firstOrNull { (name, _) ->
                archOf(name) == want
            }?.let { return it.second }
        }
        return candidates.firstOrNull { (name, _) ->
            "universal" in name || archOf(name) == null
        }?.second
    }

    /** GitHub hosts only for update download/release URLs. */
    internal fun isAllowedUpdateUrl(url: String): Boolean {
        val host = try {
            java.net.URI(url).host?.lowercase()
        } catch (_: Throwable) {
            null
        } ?: return false
        if (!url.startsWith("https://", ignoreCase = true)) {
            return false
        }
        return host == "github.com" ||
            host == "api.github.com" ||
            host == "objects.githubusercontent.com" ||
            host.endsWith(".githubusercontent.com")
    }

    /** "0.7.0-beta", "0.7.0-rc1" … (anything after a '-'). */
    internal fun isPrereleaseTag(version: String): Boolean =
        version.trim().removePrefix("v").contains('-')

    /**
     * Numeric dotted-version compare: "0.2.0" > "0.1.9", and a stable
     * release outranks its own prereleases: "0.7.0" > "0.7.0-beta".
     */
    internal fun isNewer(latest: String, current: String): Boolean =
        compareVersions(latest, current) > 0

    /**
     * Version order: numeric core, stable > its prereleases,
     * prerelease suffix compared token-wise with NUMERIC
     * runs compared as numbers (v0.7.8): beta10 > beta2,
     * where plain string compare said the opposite.
     */
    internal fun compareVersions(a: String, b: String): Int {
        fun core(v: String) = v.trim().removePrefix("v")
            .substringBefore('-').split(".")
            .map { it.takeWhile { c -> c.isDigit() }.toIntOrNull() ?: 0 }
        fun suffix(v: String) = v.trim().removePrefix("v")
            .substringAfter('-', "")
        val ac = core(a)
        val bc = core(b)
        for (i in 0 until maxOf(ac.size, bc.size)) {
            val av = ac.getOrElse(i) { 0 }
            val bv = bc.getOrElse(i) { 0 }
            if (av != bv) return av.compareTo(bv)
        }
        val aSuffix = suffix(a)
        val bSuffix = suffix(b)
        if (aSuffix == bSuffix) return 0
        if (aSuffix.isEmpty()) return 1 // stable > prerelease
        if (bSuffix.isEmpty()) return -1
        fun tokens(s: String): List<String> =
            Regex("[0-9]+|[^0-9]+").findAll(s.lowercase())
                .map { it.value.trim('.', '-', '_') }
                .filter { it.isNotEmpty() }
                .toList()
        val at = tokens(aSuffix)
        val bt = tokens(bSuffix)
        for (i in 0 until maxOf(at.size, bt.size)) {
            val av = at.getOrNull(i) ?: return -1
            val bv = bt.getOrNull(i) ?: return 1
            val an = av.toLongOrNull()
            val bn = bv.toLongOrNull()
            val cmp = if (an != null && bn != null) {
                an.compareTo(bn)
            } else {
                av.compareTo(bv)
            }
            if (cmp != 0) return cmp
        }
        return 0
    }
}
