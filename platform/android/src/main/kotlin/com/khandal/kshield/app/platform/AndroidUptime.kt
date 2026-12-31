package com.khandal.kshield.app.platform

import android.os.SystemClock
import com.khandal.kshield.app.checks.base.UptimeProbe
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Source
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/** The clock since boot, deep sleep included; it needs no permission. */
internal object AndroidUptime : UptimeProbe {
    override fun sinceBoot(): Reading<Duration> {
        val source = Source("SystemClock.elapsedRealtime()")
        return probe(source) { Reading.Value(SystemClock.elapsedRealtime().milliseconds, source) }
    }
}
