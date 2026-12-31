package com.khandal.kshield.app.checks.adb

import com.khandal.kshield.app.core.Check

/**
 * Registry of ADB-tier checks, in display order. They run only once the user has granted what
 * [com.khandal.kshield.app.core.CheckSpec.requires] lists, or Shizuku covers it; until then
 * they show as N/A.
 */
fun adbChecks(probes: AdbProbes): List<Check> = (
    listOf(
        SmartLockCheck(probes.dumpsys, probes.packages),
        FolderAccessCheck(probes.dumpsys, probes.packages),
        DefaultUsbConfigurationCheck(probes.dumpsys, probes::usbDefaultFromRoot, probes::usbDefaultFromShizuku),
        BackgroundSensorUseCheck(probes.dumpsys, probes.packages),
    ) + SpecialAccessCheck.Access.entries.map { SpecialAccessCheck(it, probes.dumpsys, probes.packages) } +
        WifiMacCheck(probes.dumpsys) +
        OpenWifiCheck(probes.dumpsys, probes.policy) +
        HiddenWifiCheck(probes.dumpsys) +
        WepWifiCheck(probes.dumpsys) +
        EnterpriseWifiCheck(probes.dumpsys) +
        HotspotCheck(probes.dumpsys, probes::hotspotConfigurationFromRoot, probes.samsungWifiSettings) +
        PasspointCheck(probes.dumpsys, probes.samsungWifiSettings, probes::supportsPasspoint) +
        PrintingServicesCheck(probes.dumpsys, probes.packages, probes::hasPrintServices) +
        FullScreenAlertsCheck(probes.dumpsys, probes.packages, probes.permissions) +
        DoNotDisturbAccessCheck(probes.dumpsys, probes.packages) +
        SensorPrivacyCheck(probes.dumpsys, probes::supportedPrivacySensors) +
        MotionSensorListenersCheck(probes.dumpsys, probes.packages) +
        BluetoothDevicesCheck(probes.dumpsys, probes::connectedGattPeers) +
        CallForwardingCheck(probes.dumpsys, probes.cellular) +
        HiddenBackgroundCheck(probes.dumpsys, probes.footprints, probes.packages) +
        BackgroundDataUseCheck(probes.dumpsys, probes.packages, probes.defaultApps) +
        ScreenCaptureCheck(probes.dumpsys, probes.packages)
    )
    // Grouped by category like the other registries (a stable sort keeps the order within each);
    // screen capture is one of the special access switches but belongs to Suspicious apps.
    .sortedBy { it.spec.category.ordinal }
