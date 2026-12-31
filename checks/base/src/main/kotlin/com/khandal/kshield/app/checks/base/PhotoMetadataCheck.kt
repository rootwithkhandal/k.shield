package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate

/** Inventory of photo read grants. Android has no separate grant for each EXIF or XMP field. */
class PhotoMetadataCheck(private val permissions: PermissionProbe, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        "APPS-4026", Category.PRIVACY, "Apps with photo library permissions", Severity.INFO,
        "Apps with photo library permissions may read metadata such as capture times and camera models in the photos Android makes available to them. " +
            "The original-location permission can also let an app request unredacted location metadata for accessible media. " +
            "This inventory uses permission grants. It excludes individual photo picker and shared-file grants.",
        Remediation("Review Photos and videos or Storage in the listed app's permissions."),
        failsWhen = "never (reports photo read grants and original-location permission)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val image = "android.permission.READ_MEDIA_IMAGES"
        val selected = "android.permission.READ_MEDIA_VISUAL_USER_SELECTED"
        val legacy = "android.permission.READ_EXTERNAL_STORAGE"
        val location = "android.permission.ACCESS_MEDIA_LOCATION"
        val grants = permissions.holders(setOf(image, selected, legacy, location))
        return grants.evaluate("Photo permission grants", emptyList()) { entries ->
            // Android can grant selected visual media to an app that only requested videos.
            val imageRequests = if (context.sdkInt >= 34 && entries.values.any { selected in it && image !in it }) {
                val requested = permissions.requesters(setOf(image, legacy))
                if (requested !is Reading.Value) return@evaluate Outcome.unknown("Could not verify which apps requested photo access")
                requested.value
            } else emptyMap()
            val installed = packages.installedApps()
            installed.evaluate("Installed apps", emptyList()) { apps ->
                val evidence = apps.sortedBy { it.packageName }.mapNotNull { app ->
                    val held = entries[app.packageName].orEmpty()
                    val scope = when {
                        context.sdkInt >= 34 && image in held && selected in held ->
                            "Image-read and selected-media grants"
                        context.sdkInt >= 33 && image in held -> "Image-read grant"
                        context.sdkInt >= 34 && selected in held && imageRequests[app.packageName].orEmpty().any {
                            it == image || (it == legacy && app.targetSdk < 33)
                        } -> "Selected-media grant for requested photo access"
                        legacy in held && (context.sdkInt < 33 || app.targetSdk < 33) -> "Legacy shared-storage read grant"
                        else -> return@mapNotNull null
                    }
                    val note = buildString {
                        append(scope)
                        if (context.sdkInt >= 34 && image in held) append(". Android may limit access to a selection")
                        if (context.sdkInt >= 29 && location in held) append(". Original-location permission also granted")
                    }
                    Evidence("Photo library permission", packages.label(app.packageName), grants.source,
                        note = note, packageName = app.packageName)
                }
                val total = Evidence("Apps with photo library permissions", evidence.size.toString(), grants.source)
                Outcome.pass("Inventory only. Apps with photo library permissions in this profile: ${evidence.size}", listOf(total) + evidence)
            }
        }
    }
}
