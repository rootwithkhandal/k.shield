package com.khandal.kshield.app.common

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CoreCommonTest {

    @Test
    fun `settings key rejects leading hyphens and invalid characters`() {
        assertTrue(ShellValidation.isAllowedSetting("global", "adb_enabled"))
        assertTrue(ShellValidation.isAllowedSetting("secure", "private_dns_mode"))
        assertTrue(ShellValidation.isAllowedSetting("system", "screen.off-timeout"))
        assertFalse(ShellValidation.isAllowedSetting("global", "-h"))
        assertFalse(ShellValidation.isAllowedSetting("global", "--user"))
        assertFalse(ShellValidation.isAllowedSetting("global", "foo;id"))
        assertFalse(ShellValidation.isAllowedSetting("other", "adb_enabled"))
        assertFalse(ShellValidation.isAllowedSetting("global", ""))
        assertFalse(ShellValidation.isAllowedSetting("global", "a".repeat(101)))
    }

    @Test
    fun `dumpsys timeout matches only AOSP timeout marker`() {
        assertTrue(ShellValidation.isDumpsysTimeoutLine("*** SERVICE 'appops' DUMP TIMEOUT (10000ms) EXPIRED ***"))
        assertTrue(ShellValidation.isDumpsysTimeoutLine("  *** SERVICE 'sensorservice' DUMP TIMEOUT (1000ms) EXPIRED ***  "))
        assertFalse(ShellValidation.isDumpsysTimeoutLine("*** SERVICE fake app note containing TIMEOUT"))
        assertFalse(ShellValidation.isDumpsysTimeoutLine("appops TIMEOUT"))
    }

    @Test
    fun `root managers registry includes Magisk Alpha and SukiSU Ultra`() {
        assertTrue("io.github.vvb2060.magisk" in RootManagers.MANAGER_APPS)
        assertTrue("com.sukisu.ultra" in RootManagers.MANAGER_APPS)
        assertTrue(RootManagers.ROOT_APP_PACKAGES.containsAll(RootManagers.MANAGER_APPS.keys))
        assertTrue(RootManagers.ROOT_APP_PACKAGES.containsAll(RootManagers.LEGACY_AND_HOOKING_APPS))
    }
}
