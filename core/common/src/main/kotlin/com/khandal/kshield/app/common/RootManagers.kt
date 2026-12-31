package com.khandal.kshield.app.common

/**
 * Canonical registry of known root manager and hooking framework packages shared by
 * base-tier detection (`INTG-1050`) and privileged shell identification (`RootShell`).
 */
object RootManagers {
    /** Known root manager apps mapped to display names (excludes renamed/hidden Magisk stubs). */
    val MANAGER_APPS: Map<String, String> = linkedMapOf(
        "com.topjohnwu.magisk" to "Magisk",
        "io.github.vvb2060.magisk" to "Magisk Alpha",
        "io.github.huskydg.magisk" to "Kitsune Mask",
        "me.weishu.kernelsu" to "KernelSU",
        "com.rifsxd.ksunext" to "KernelSU Next",
        "com.sukisu.ultra" to "SukiSU Ultra",
        "me.bmax.apatch" to "APatch",
    )

    /** Legacy root managers and root-dependent hooking frameworks checked in app inventory. */
    val LEGACY_AND_HOOKING_APPS: Set<String> = linkedSetOf(
        "eu.chainfire.supersu", // SuperSU
        "com.koushikdutta.superuser", // Superuser
        "com.noshufou.android.su", // Superuser (ChainsDD)
        "com.kingroot.kinguser", // KingRoot
        "com.kingo.root", // Kingo Root
        "de.robv.android.xposed.installer", // Xposed
        "org.meowcat.edxposed.manager", // EdXposed
        "org.lsposed.manager", // LSPosed
    )

    /** Every package considered a root manager or root-dependent hooking app. */
    val ROOT_APP_PACKAGES: Set<String> = MANAGER_APPS.keys + LEGACY_AND_HOOKING_APPS
}
