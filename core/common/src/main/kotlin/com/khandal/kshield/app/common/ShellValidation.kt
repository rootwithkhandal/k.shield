package com.khandal.kshield.app.common

/**
 * Shared validation rules for privileged read-only shell boundaries (`ShellService`, `RootShell`,
 * and `AndroidDumpsys`).
 */
object ShellValidation {
    /** Allowed Android Settings provider tables. */
    val SETTINGS_TABLES: Set<String> = setOf("global", "secure", "system")

    /**
     * Settings keys are lowercase ASCII with digits, underscores, dots, or hyphens, and must not
     * start with a hyphen so they cannot be parsed as CLI flags.
     */
    val SETTINGS_KEY_REGEX: Regex = Regex("[a-z0-9][a-z0-9_.-]{0,99}")

    /** Exact AOSP dumpsys timeout marker line printed when a service dump exceeds its deadline. */
    val DUMPSYS_TIMEOUT_LINE: Regex = Regex("""^\*\*\* SERVICE '[^']+' DUMP TIMEOUT \(\d+ms\) EXPIRED \*\*\*$""")

    fun isAllowedSetting(table: String?, key: String?): Boolean =
        table != null && table in SETTINGS_TABLES && key != null && SETTINGS_KEY_REGEX.matches(key)

    fun isDumpsysTimeoutLine(line: String): Boolean = DUMPSYS_TIMEOUT_LINE.matches(line.trim())
}
