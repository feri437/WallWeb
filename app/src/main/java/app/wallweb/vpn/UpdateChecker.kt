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
            /** Published versionCode when stated, so a
             *  1.0 / 1.0 pair can show which build. */
            val latestCode: Long? = null,
        ) : Result()
        data class UpdateAvailable(
            val latestVersion: String,
            val downloadUrl: String?,
            val releaseUrl: String?,
            /** SHA-256 of the chosen APK from the release
             *  (asset digest / release notes), if published. */
            val expectedSha256: String? = null,
            /** Signing-cert SHA-256 stated in the release. */
            val expectedCertSha256: String? = null,
            /** Release versionCode from the notes, when
             *  stated: 1.0 -> 1.0 updates differ only by
             *  code, so identity/dedupe must carry it. */
            val latestCode: Long? = null,
        ) : Result()
        data class Failed(val reason: String) : Result()
    }

    suspend fun check(
        currentVersion: String,
        currentCode: Long = 0L,
    ): Result = withContext(Dispatchers.IO) {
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
            var chosenCode: Long? = null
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
                // Official 1.0 (code 115) follows the
                // 1.0.21 pre-release line: versionName
                // alone would rank it OLDER. Release
                // notes carry "Version code: N"; when
                // present it decides both the maximum
                // and newness, versionName is display.
                // Accept every notes shape we have
                // shipped: "Version code: 117",
                // "version code = 117" and the prepare
                // script's "versionCode `117`" — the
                // last silently parsed as no code, so
                // a 1.0 -> 1.0 update (same name, newer
                // code) was never offered (audit 125).
                // Markdown-tolerant separator: a notes
                // line "Version code: **121**" (or with
                // an em dash / parentheses) used to parse
                // as no code, so a 1.0 -> 1.0 update was
                // never offered.
                val code = Regex(
                    """(?i)version\s*code[\s:=*_`\-\u2014()]{0,12}(\d+)""",
                ).find(release.optString("body"))
                    ?.groupValues?.get(1)?.toLongOrNull()
                // One-sided code (1.1): a newer tag whose
                // notes omit the code must not be shadowed
                // by an older coded release (and vice
                // versa) — fall back to tag comparison.
                val better = chosen == null ||
                    (code != null && chosenCode != null &&
                        code > chosenCode!!) ||
                    ((code == null) != (chosenCode == null) &&
                        compareVersions(tag, chosenTag) > 0) ||
                    (code == null && chosenCode == null &&
                        compareVersions(tag, chosenTag) > 0)
                if (better) {
                    chosen = release
                    chosenTag = tag
                    chosenCode = code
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
            val apkDigests = mutableMapOf<String, String>()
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
                        asset.optString("digest")
                            .removePrefix("sha256:")
                            .lowercase()
                            .takeIf {
                                it.matches(Regex("[0-9a-f]{64}"))
                            }?.let { apkDigests[url] = it }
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

            val newer = if (chosenCode != null &&
                currentCode > 0
            ) {
                chosenCode!! > currentCode
            } else if (chosenTag == "1.0" &&
                currentVersion.startsWith("1.0.") &&
                currentVersion != "1.0"
            ) {
                // Official 1.0 follows the 1.0.x
                // pre-release line even if the release
                // notes omit the version-code line.
                true
            } else {
                isNewer(chosenTag, currentVersion)
            }
            if (newer) {
                val bodyText = json.optString("body")
                fun hexAfter(label: String): String? =
                    Regex(
                        label + "[^0-9a-fA-F]*([0-9a-fA-F]{64})",
                    ).find(bodyText)?.groupValues?.get(1)
                        ?.lowercase()
                Result.UpdateAvailable(
                    chosenTag, apkUrl, releaseUrl,
                    // Notes hash only when it is tied to
                    // the chosen asset name (1.1): the
                    // first hash in multi-asset notes may
                    // belong to another ABI and false-fail.
                    expectedSha256 = apkUrl?.let {
                        apkDigests[it]
                    } ?: apkUrl?.let { url ->
                        releaseApks.firstOrNull {
                            it.second == url
                        }?.first?.let { assetName ->
                            Regex(
                                Regex.escape(assetName) +
                                    "[^0-9a-fA-F]*" +
                                    "([0-9a-fA-F]{64})",
                                RegexOption.IGNORE_CASE,
                            ).find(bodyText)?.groupValues
                                ?.get(1)?.lowercase()
                        }
                    },
                    expectedCertSha256 =
                        hexAfter("Signing certificate SHA-256"),
                    latestCode = chosenCode,
                )
            } else {
                Result.UpToDate(currentVersion, chosenTag, chosenCode)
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

    sealed class VerifyResult {
        data object Verified : VerifyResult()
        data class Failed(val reason: String) : VerifyResult()
    }

    /**
     * Download the update APK to cache and verify it
     * (v1.0.21, Mirrly idea): SHA-256 against the
     * release digest when published, package name,
     * newer versionCode, and signing-certificate
     * continuity with the installed app (plus the
     * release-stated cert when present). Any mismatch
     * deletes the file and fails honestly — the caller
     * must not open the download then. No install
     * permission is added; after verification the
     * browser download remains the install path.
     */
    suspend fun downloadAndVerify(
        context: android.content.Context,
        update: Result.UpdateAvailable,
    ): VerifyResult = withContext(Dispatchers.IO) {
        val url = update.downloadUrl
            ?: return@withContext VerifyResult.Failed("no apk url")
        if (!isAllowedUpdateUrl(url)) {
            return@withContext VerifyResult.Failed("url not allowed")
        }
        val file = java.io.File(
            context.cacheDir, "wallweb-update.apk",
        )
        try {
            val digest = java.security.MessageDigest
                .getInstance("SHA-256")
            var total = 0L
            val conn = (URL(url).openConnection()
                as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 30_000
                setRequestProperty("User-Agent", "WallWeb-Android")
            }
            // Total deadline + cancellation (audit
            // code 127): per-read timeout alone let a
            // slow-drip server hold the verify (and
            // the Settings spinner) indefinitely, and
            // a cancelled coroutine kept downloading
            // up to 250 MB in the background.
            val downloadDeadlineMs =
                System.currentTimeMillis() + 180_000
            try {
                if (conn.responseCode !in 200..299) {
                    return@withContext VerifyResult.Failed(
                        "HTTP ${conn.responseCode}",
                    )
                }
                conn.inputStream.use { input ->
                    file.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            currentCoroutineContext()
                                .ensureActive()
                            if (System.currentTimeMillis() >
                                downloadDeadlineMs
                            ) {
                                return@withContext VerifyResult
                                    .Failed("download timeout")
                            }
                            val read = input.read(buffer)
                            if (read < 0) break
                            total += read
                            if (total > 250L * 1024 * 1024) {
                                return@withContext VerifyResult
                                    .Failed("apk too large")
                            }
                            digest.update(buffer, 0, read)
                            output.write(buffer, 0, read)
                        }
                    }
                }
            } finally {
                conn.disconnect()
            }
            val sha = digest.digest()
                .joinToString("") { "%02x".format(it) }
            val expected = update.expectedSha256
            if (expected != null && sha != expected) {
                DiagLog.log(
                    "update verify sha mismatch",
                    "expected=$expected actual=$sha " +
                        ErrorCodes.tag(
                            ErrorCodes.UPDATE_FAILED,
                        ),
                )
                return@withContext VerifyResult.Failed(
                    "sha256 mismatch",
                )
            }
            val pm = context.packageManager
            val flags = android.content.pm.PackageManager
                .GET_SIGNING_CERTIFICATES
            val archive = pm.getPackageArchiveInfo(
                file.absolutePath, flags,
            ) ?: return@withContext VerifyResult.Failed(
                "unreadable apk",
            )
            if (archive.packageName != context.packageName) {
                return@withContext VerifyResult.Failed(
                    "package mismatch",
                )
            }
            val installed = pm.getPackageInfo(
                context.packageName, flags,
            )
            if (archive.longVersionCode <=
                installed.longVersionCode
            ) {
                return@withContext VerifyResult.Failed(
                    "not newer",
                )
            }
            // The verified file must BE the advertised
            // release (audit code 127): newer-than-
            // installed + same cert alone would accept
            // a substituted older-but-still-newer
            // signed build (rollback) when no digest
            // was published.
            val advertisedCode = update.latestCode
            if (advertisedCode != null &&
                archive.longVersionCode != advertisedCode
            ) {
                return@withContext VerifyResult.Failed(
                    "version code mismatch",
                )
            }
            fun certHashes(
                signatures: Array<
                    out android.content.pm.Signature>?,
            ): Set<String> =
                signatures?.map { signature ->
                    java.security.MessageDigest
                        .getInstance("SHA-256")
                        .digest(signature.toByteArray())
                        .joinToString("") {
                            "%02x".format(it)
                        }
                }?.toSet() ?: emptySet()
            val archiveCerts = certHashes(
                archive.signingInfo?.apkContentsSigners,
            )
            val installedCerts = certHashes(
                installed.signingInfo?.apkContentsSigners,
            )
            // Key rotation (v3 signing is enabled):
            // a legitimately rotated archive's current
            // signer differs, but its signing history
            // contains the installed signer — that is
            // the continuity Android itself accepts.
            val archiveHistory = certHashes(
                archive.signingInfo
                    ?.signingCertificateHistory,
            )
            if (archiveCerts.isEmpty() ||
                (archiveCerts.intersect(installedCerts)
                    .isEmpty() &&
                    archiveHistory.intersect(installedCerts)
                        .isEmpty())
            ) {
                return@withContext VerifyResult.Failed(
                    "signing cert mismatch",
                )
            }
            val expectedCert = update.expectedCertSha256
            if (expectedCert != null &&
                expectedCert !in archiveCerts
            ) {
                return@withContext VerifyResult.Failed(
                    "release cert mismatch",
                )
            }
            DiagLog.log(
                "update verified",
                "sha256=${sha.take(12)}… cert=continuous " +
                    "digestPublished=${expected != null}",
            )
            VerifyResult.Verified
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            VerifyResult.Failed(
                e.message ?: e.javaClass.simpleName,
            )
        } finally {
            runCatching { file.delete() }
        }
    }

    /**
     * Pick the APK for this device (v1.0.3). Release
     * assets are named WallWebVPN-1.0-universal/arm64/
     * armeabi-v7a.apk (older releases said WallWeb-1.0-…
     * and arm32 — all accepted, new WallWebVPN- name
     * preferred so the download shows the app name;
     * display name stays "WallWeb VPN"), while
     * Android ABIs are arm64-v8a/armeabi-v7a — the old
     * substring match missed both, and its fallback
     * could hand an arm64 phone the arm32 APK (first
     * asset alphabetically).
     *
     * Priority (audit): primary ABI exact, then
     * universal/no-arch, then secondary ABI exact —
     * a universal build beats a secondary-ABI build
     * (which may run translated/slow), and a name
     * carrying ANY explicit arch token is eligible
     * only for that arch, even if it also says
     * "universal" ("wallweb-universal-arm64.apk" must
     * never land on an arm32 phone via the universal
     * fallback). Aliases: aarch64 = arm64,
     * armv7/armv7l/armeabi = arm32.
     */
    internal fun pickApkUrl(
        candidates: List<Pair<String, String>>,
        abis: List<String>,
    ): String? {
        // Defence in depth: never hand out a URL the
        // allowlist rejects, even if a caller forgot
        // to filter candidates first.
        val safe = candidates.filter { (_, url) ->
            isAllowedUpdateUrl(url)
        }
        if (safe.isEmpty()) return null
        fun archsOf(name: String): Set<String> {
            val found = mutableSetOf<String>()
            // Token boundaries: separators (- _ . /)
            // delimit, letters/digits do not, so
            // "alarm64" is not arm64 and "arm64_v8a"
            // is. x86 must not also fire inside
            // x86_64 (the _64 tail disqualifies it).
            fun has(token: String): Boolean =
                Regex(
                    "(?<![a-z0-9])" + Regex.escape(token) +
                        "(?![a-z0-9])",
                ).containsMatchIn(name)
            if (has("arm64") || has("aarch64") ||
                has("arm64v8a") || has("armv8")
            ) {
                found += "arm64"
            }
            if (has("armeabi-v7a") || has("armeabi") ||
                has("arm32") ||
                has("armv7") || has("armv7l") ||
                has("armv7a")
            ) {
                found += "arm32"
            }
            if (has("x86_64")) found += "x86_64"
            if (Regex("(?<![a-z0-9])x86(?![a-z0-9_])")
                    .containsMatchIn(name)
            ) {
                found += "x86"
            }
            return found
        }
        fun wantOf(abi: String): String? = when {
            abi.startsWith("arm64") ||
                abi.startsWith("aarch64") -> "arm64"
            abi.startsWith("armeabi") ||
                abi.startsWith("armv7") ||
                abi.startsWith("arm32") -> "arm32"
            abi == "x86_64" -> "x86_64"
            abi.startsWith("x86") -> "x86"
            else -> null
        }
        val wants = abis.mapNotNull { wantOf(it) }
            .distinct()
        // Within one arch class prefer the current
        // WallWebVPN-… download name over the old
        // WallWeb-… name (both accepted).
        fun preferred(
            matches: List<Pair<String, String>>,
        ): String? = (matches.firstOrNull { (name, _) ->
            name.lowercase().startsWith("wallwebvpn-")
        } ?: matches.firstOrNull())?.second
        fun exact(want: String): String? =
            preferred(safe.filter { (name, _) ->
                want in archsOf(name)
            })
        // 1) Primary ABI exact.
        wants.firstOrNull()?.let { exact(it) }
            ?.let { return it }
        // 2) Universal / no-arch: an explicit arch
        //    token disqualifies, "universal" in the
        //    name notwithstanding.
        preferred(safe.filter { (name, _) ->
            archsOf(name).isEmpty()
        })?.let { return it }
        // 3) Secondary ABI exact, in device order.
        for (want in wants.drop(1)) {
            exact(want)?.let { return it }
        }
        return null
    }

    /**
     * Update URLs are restricted to THIS repo's
     * GitHub Releases (audit): https://github.com/
     * feri437/WallWeb/releases/... only. Any other
     * repo, host (incl. *.githubusercontent.com
     * signed-asset hosts, whose opaque paths cannot
     * be tied back to this repo), userinfo, port,
     * query or fragment is rejected — a tampered/
     * compromised API answer must not point the
     * download button anywhere else. The API's
     * browser_download_url and html_url for a real
     * release both live under that prefix.
     */
    internal fun isAllowedUpdateUrl(url: String): Boolean {
        val uri = try {
            java.net.URI(url)
        } catch (_: Throwable) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true) ||
            uri.host?.lowercase() != "github.com" ||
            uri.userInfo != null ||
            (uri.port != -1 && uri.port != 443) ||
            uri.query != null ||
            uri.fragment != null
        ) {
            return false
        }
        // GitHub owner/repo paths are case-insensitive;
        // compare lowercased, anchored at the start so
        // /feri437/WallWeb-evil/... cannot pass.
        val path = (uri.path ?: return false).lowercase()
        val prefix = "/" + Config.GITHUB_REPO.lowercase() +
            "/releases"
        return path == prefix || path.startsWith("$prefix/")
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
