package com.khandal.kshield.app.platform

import com.khandal.kshield.app.checks.base.FileProbe
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Source
import java.io.File

/** Existence checks only; a path SELinux hides from apps reads as absent. */
internal object AndroidFiles : FileProbe {
    override fun existing(paths: List<String>): Reading<List<String>> {
        val source = Source("File.exists() on known paths")
        return probe(source) { Reading.Value(paths.filter { File(it).exists() }, source) }
    }
}
