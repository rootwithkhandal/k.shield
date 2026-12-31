package com.khandal.kshield.app.schedule

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import com.khandal.kshield.app.KShieldViewModel
import com.khandal.kshield.app.core.CheckSpec
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours

/**
 * How often k.shield scans in the background. Android picks the moment within [flex] at the end of
 * each period, and may wait longer to save battery.
 */
enum class ScanInterval(val period: Duration, val flex: Duration) {
    OFF(Duration.ZERO, Duration.ZERO),
    DAILY(1.days, 3.hours),
    WEEKLY(7.days, 12.hours),
    ;

    /**
     * A scheduled scan that starts later than this after the one before (or after the schedule
     * began) ran late: past the window Android gives itself, plus the longest gap Doze leaves
     * between its maintenance windows.
     */
    val lateAfter: Duration get() = period + flex + DOZE_GRACE

    private companion object {
        val DOZE_GRACE = 6.hours
    }
}

/** The scheduled scan's settings, in the same file as the app's other settings. */
class ScheduleSettings(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(KShieldViewModel.PREFS, Context.MODE_PRIVATE)

    var interval: ScanInterval
        get() = prefs.getString(KEY_INTERVAL, null).let { name -> ScanInterval.entries.firstOrNull { it.name == name } }
            ?: ScanInterval.OFF
        set(value) = prefs.edit().putString(KEY_INTERVAL, value.name).apply()

    /**
     * Every scheduled scan ends with a notification. Off by default: turning it on is what asks
     * Android 13+ for the notification permission. While off, scans run quietly and the app shows
     * the last result.
     */
    var notify: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY, false)
        set(value) = prefs.edit().putBoolean(KEY_NOTIFY, value).apply()

    /**
     * The notification lists what got worse, got fixed or could not run; otherwise it gives only the
     * score and the previous one. On by default.
     */
    var verbose: Boolean
        get() = prefs.getBoolean(KEY_VERBOSE, true)
        set(value) = prefs.edit().putBoolean(KEY_VERBOSE, value).apply()

    /** When the last scheduled scan finished, in epoch milliseconds; null before the first. */
    val lastRun: Long? get() = prefs.getLong(KEY_LAST_RUN, 0L).takeIf { it > 0L }

    /** The last scheduled scan's score; null before the first, or when it had none. */
    val lastScore: Int? get() = prefs.getInt(KEY_LAST_SCORE, -1).takeIf { it >= 0 }

    /** Non-exportable HMAC-SHA256 signer stored in Android Keystore. Migrates any legacy hex pref once. */
    internal fun snapshotSigner(): (ByteArray) -> ByteArray = synchronized(Companion) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val key = (keyStore.getKey(SNAPSHOT_KEY_ALIAS, null) as? SecretKey) ?: run {
            val legacy = prefs.getString(KEY_LEGACY_SNAPSHOT_HMAC, null)
            if (legacy != null && legacy.matches(LEGACY_KEY_HEX)) {
                val spec = SecretKeySpec(legacy.hexToByteArray(), KeyProperties.KEY_ALGORITHM_HMAC_SHA256)
                val protection = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()
                keyStore.setEntry(SNAPSHOT_KEY_ALIAS, KeyStore.SecretKeyEntry(spec), protection)
                prefs.edit().remove(KEY_LEGACY_SNAPSHOT_HMAC).commit()
                keyStore.getKey(SNAPSHOT_KEY_ALIAS, null) as SecretKey
            } else {
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE).apply {
                    init(
                        KeyGenParameterSpec.Builder(SNAPSHOT_KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .build(),
                    )
                }.generateKey()
            }
        }
        // Always purge any leftover legacy hex key if a prior process died before flushing prefs.
        if (prefs.contains(KEY_LEGACY_SNAPSHOT_HMAC)) {
            prefs.edit().remove(KEY_LEGACY_SNAPSHOT_HMAC).commit()
        }
        val mac = Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256).apply { init(key) }
        return@synchronized { data -> mac.doFinal(data) }
    }

    /** Number of checks that regressed or flagged a new app. */
    val lastNewIssues: Int get() = prefs.getInt(KEY_LAST_NEW_ISSUES, 0)

    fun recordRun(at: Long, score: Int?, newIssues: Int) {
        prefs.edit()
            .putLong(KEY_LAST_RUN, at)
            .putInt(KEY_LAST_SCORE, score ?: -1)
            .putInt(KEY_LAST_NEW_ISSUES, newIssues)
            .apply()
    }

    /** By when the next scheduled scan should have started, in epoch milliseconds; null before timing began. */
    private val dueBy: Long? get() = prefs.getLong(KEY_DUE_BY, 0L).takeIf { it > 0L }

    /**
     * Whether scheduled scans run late: the last one JobScheduler started was late, or the next one
     * is overdue now. Android or the phone's battery saver held k.shield back, or the phone was off.
     */
    fun late(now: Long): Boolean {
        if (interval == ScanInterval.OFF) return false
        val due = dueBy
        return prefs.getBoolean(KEY_RAN_LATE, false) || (due != null && now > due)
    }

    /** A new job: the first scan is due within [ScanInterval.lateAfter] of [now]. */
    fun startTiming(now: Long, interval: ScanInterval) {
        prefs.edit()
            .putLong(KEY_DUE_BY, now + interval.lateAfter.inWholeMilliseconds)
            .putBoolean(KEY_RAN_LATE, false)
            .apply()
    }

    /**
     * JobScheduler ran the scan that started at [startedAt]: records whether it was late, and when
     * the next one is due. Not for scans the user starts ("Run one now").
     */
    fun recordJobRun(startedAt: Long) {
        val interval = interval
        if (interval == ScanInterval.OFF) return
        prefs.edit()
            .putBoolean(KEY_RAN_LATE, ranLate(startedAt, dueBy))
            .putLong(KEY_DUE_BY, startedAt + interval.lateAfter.inWholeMilliseconds)
            .apply()
    }

    /** No schedule, nothing to time. */
    fun clearTiming() {
        prefs.edit().remove(KEY_DUE_BY).remove(KEY_RAN_LATE).apply()
    }

    /** The root tier switch the app's screens set; a scheduled scan follows it too. */
    val rootEnabled: Boolean get() = prefs.getBoolean(KShieldViewModel.KEY_ROOT, false)

    /** Checks the user muted, by their current ids; left out of the score and of what counts as a change. */
    val muted: Set<String>
        get() = prefs.getStringSet(KShieldViewModel.KEY_MUTED, null).orEmpty().mapTo(HashSet()) { CheckSpec.currentId(it) }

    internal companion object {
        private const val KEY_INTERVAL = "schedule_interval"
        private const val KEY_NOTIFY = "schedule_notify"
        private const val KEY_VERBOSE = "schedule_verbose"
        private const val KEY_LAST_RUN = "schedule_last_run"
        private const val KEY_LAST_SCORE = "schedule_last_score"
        private const val KEY_LAST_NEW_ISSUES = "schedule_last_new_issues"
        private const val KEY_DUE_BY = "schedule_due_by"
        private const val KEY_RAN_LATE = "schedule_ran_late"
        private const val KEY_LEGACY_SNAPSHOT_HMAC = "snapshot_hmac_key"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val SNAPSHOT_KEY_ALIAS = "kshield-snapshot-hmac"
        private val LEGACY_KEY_HEX = Regex("[0-9a-f]{64}")

        /** A scan that started after it was [dueBy] ran late; with no due time yet, it can't have. */
        fun ranLate(startedAt: Long, dueBy: Long?): Boolean = dueBy != null && startedAt > dueBy
    }
}
