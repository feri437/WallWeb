package app.wallweb.vpn

/**
 * Quotable error codes (RahVPN idea, clean-room): a
 * small stable registry so a user can quote one code
 * («WW-E101») instead of describing a failure, and the
 * same code appears in the DiagLog line for that
 * failure. Codes are never reused or renumbered;
 * new failures get new numbers. User-visible text
 * carries the code in the string resource itself
 * (FA/EN parity), log lines append [tag].
 * Table: docs/rahvpn-ideas-2026-12-14.md.
 */
object ErrorCodes {

    /** Every route in the ladder failed to connect. */
    const val ALL_ROUTES_FAILED = "WW-E101"

    /** A route/config connected but HTTPS proof failed
     *  or the exit was rejected (wrong/unread/RU-CN). */
    const val PROOF_FAILED = "WW-E102"

    /** Copying the report/log to the clipboard failed. */
    const val COPY_FAILED = "WW-E103"

    /** Update check or update download/verify failed. */
    const val UPDATE_FAILED = "WW-E104"

    /** The VPN TUN interface could not be started. */
    const val TUN_FAILED = "WW-E105"

    /** No usable connection core for this device/ABI. */
    const val CORE_MISSING = "WW-E106"

    /** Every registered code, for uniqueness checks. */
    val ALL: List<String> = listOf(
        ALL_ROUTES_FAILED,
        PROOF_FAILED,
        COPY_FAILED,
        UPDATE_FAILED,
        TUN_FAILED,
        CORE_MISSING,
    )

    /** Log-line suffix, e.g. `code=WW-E101`. */
    fun tag(code: String): String = "code=$code"
}
