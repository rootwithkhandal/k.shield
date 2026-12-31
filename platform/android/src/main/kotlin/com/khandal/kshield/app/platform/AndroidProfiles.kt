package com.khandal.kshield.app.platform

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.os.UserManager
import com.khandal.kshield.app.checks.adb.Dumpsys
import com.khandal.kshield.app.checks.base.ProfileProbe
import com.khandal.kshield.app.checks.base.ProfileState
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Source

/**
 * The profiles of the user k.shield runs in, and whether an organization owns the phone. Neither
 * call needs a permission: UserManagerService answers any app about its own profile group, hidden
 * profiles such as a Private Space included, and DevicePolicyManagerService checks no caller for
 * `isOrganizationOwnedDeviceWithManagedProfile` (both read in AOSP's main branch, November 2026).
 */
internal class AndroidProfiles(
    private val context: Context,
    private val dumpsys: Dumpsys,
) : ProfileProbe {

    /** As k.shield with the adb grants, else through Shizuku or root; an app without them is refused. */
    override fun usersDump(): Reading<String> = dumpsys.dump("user")

    override fun state(): Reading<ProfileState> {
        val source = Source("UserManager.getUserProfiles()")
        val users = context.getSystemService(UserManager::class.java)
            ?: return Reading.Unsupported("no user service", source)
        return probe(source) {
            Reading.Value(ProfileState(profiles = users.userProfiles.size, isSystemUser = users.isSystemUser), source)
        }
    }

    override fun organizationOwned(): Reading<Boolean> {
        val source = Source("DevicePolicyManager.isOrganizationOwnedDeviceWithManagedProfile()")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return Reading.Unsupported("needs Android 11 (API 30)", source)
        }
        val policy = context.getSystemService(DevicePolicyManager::class.java)
            ?: return Reading.Unsupported("no DevicePolicyManager service", source)
        return probe(source) { Reading.Value(policy.isOrganizationOwnedDeviceWithManagedProfile, source) }
    }
}
