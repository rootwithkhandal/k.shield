package com.khandal.kshield.app.platform

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.khandal.kshield.app.checks.base.KeyAttestation
import com.khandal.kshield.app.checks.base.StrongBoxProbe
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Source

/** StrongBox as the package manager declares it, and a throwaway key made in it. No permission. */
internal class AndroidStrongBox(private val context: Context) : StrongBoxProbe {

    override fun feature(): Reading<Int?> {
        val source = Source("PackageManager.FEATURE_STRONGBOX_KEYSTORE")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return Reading.Unsupported("needs Android 9", source)
        return probe(source) {
            // hasSystemFeature() can't tell the version; the feature list carries it.
            val declared = context.packageManager.systemAvailableFeatures
                .firstOrNull { it.name == PackageManager.FEATURE_STRONGBOX_KEYSTORE }
            Reading.Value(declared?.version, source)
        }
    }

    override fun attest(): Reading<KeyAttestation> = AndroidAttestation.attestStrongBox()
}
