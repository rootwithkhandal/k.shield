package com.khandal.kshield.app.platform

import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Source
import com.khandal.kshield.app.platform.root.CONFIG_ARG
import com.khandal.kshield.app.platform.root.parseRootConfigBatch
import java.io.StringReader
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.*
import org.junit.Test

class DiagnosticReadTest {
    @Test
    fun incompleteDumpsAreUnavailable() {
        val output = "Some valid looking data\n*** SERVICE 'appops' DUMP TIMEOUT (10000ms) EXPIRED ***"
        assertTrue(readDumpsys(StringReader(output), Source("test")) is Reading.Unavailable)
    }

    @Test
    fun streamedAndBufferedDumpsUseTheSameChecks() {
        val source = Source("test")
        val good = "valid output\n  TIMEOUT is mentioned outside a service marker"
        assertSame(good, (readDumpsys(good, source) as Reading.Value).value)
        // Non-AOSP partial marker must not trigger a false timeout.
        val fakeMarker = "ok\n  *** SERVICE 'foo' DUMP TIMEOUT"
        assertSame(fakeMarker, (readDumpsys(fakeMarker, source) as Reading.Value).value)
        val invalid = listOf(
            "" to Reading.Unavailable("dumpsys printed nothing", source),
            "  Permission Denial: refused" to Reading.Unavailable("Permission Denial: refused", source),
            "Can't find service: foo" to Reading.Unsupported("Can't find service: foo", source),
            "ok\n  *** SERVICE 'foo' DUMP TIMEOUT (10000ms) EXPIRED ***" to Reading.Unavailable("dumpsys service timed out", source),
        )
        for ((text, expected) in invalid) {
            assertEquals(expected, readDumpsys(text, source))
            assertEquals(expected, readDumpsys(text.reader(), source))
        }
    }

    @Test
    fun privilegedDumpsUseOnlyFixedCommandsAndArguments() {
        assertEquals(listOf("activity", "permissions"), SHELL_DUMPSYS_COMMANDS["activity permissions"])
        assertEquals(listOf("-t", "1", "sensorservice"), SHELL_DUMPSYS_COMMANDS["sensorservice"])
        assertNull(SHELL_DUMPSYS_COMMANDS["activity permissions --user 10"])
    }

    @Test
    fun batchRequiresEveryRecordAndCompletionMarker() {
        val encoded = Base64.getEncoder().encodeToString("absent".encodeToByteArray())
        val batch = "lsposed\t$encoded\nusb\t-\nhotspot\t-\nconfig-batch-end\n"
        assertEquals(mapOf("lsposed" to "absent", "usb" to null, "hotspot" to null), parseRootConfigBatch(batch))
        assertNull(parseRootConfigBatch(batch.substringBefore("config-batch-end")))
        assertNull(parseRootConfigBatch(batch.replace("hotspot", "usb")))
        assertNull(parseRootConfigBatch(batch.replace(encoded, "!invalid!")))
    }

    @Test
    fun rootConfigArgumentsRejectShellMetacharactersAndLeadingHyphens() {
        for (valid in listOf("tapjack", "config-batch", "0", "com.topjohnwu.magisk", "31000", "true")) {
            assertTrue("expected valid: $valid", CONFIG_ARG.matches(valid))
        }
        for (invalid in listOf("", "-c", "a b", "a;id", "$(id)", "a'b", "a\"b", "a\nb", "../x", "a/b")) {
            assertFalse("expected invalid: $invalid", CONFIG_ARG.matches(invalid))
        }
    }

    @Test
    fun clearingDoesNotWaitForTimedOutReadOrReuseItsValue() {
        val cache = ScanCache<String>()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val cleared = CountDownLatch(1)
        val source = Source("test")
        val worker = thread(isDaemon = true) {
            cache.get {
                started.countDown()
                release.await()
                Reading.Value("old", source)
            }
        }
        try {
            assertTrue(started.await(2, TimeUnit.SECONDS))
            thread(isDaemon = true) { cache.clear(); cleared.countDown() }
            assertTrue(cleared.await(2, TimeUnit.SECONDS))
            assertEquals(Reading.Value("new", source), cache.get { Reading.Value("new", source) })
        } finally {
            release.countDown()
            worker.join(2000)
        }
        assertEquals(Reading.Value("new", source), cache.get { Reading.Value("unexpected", source) })
    }
}
