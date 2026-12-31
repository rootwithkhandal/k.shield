# Shizuku starts ShellService in its own process and creates it by class name, so R8 must keep
# the class, its name and its no-argument constructor.
-keep class com.khandal.kshield.app.platform.shizuku.ShellService {
    public <init>();
}

# The root shell starts TelephonyReader.main in an app_process by class name.
-keep class com.khandal.kshield.app.platform.TelephonyReader {
    public static void main(java.lang.String[]);
}

# The root shell starts UsageReader.main the same way.
-keep class com.khandal.kshield.app.platform.UsageReader {
    public static void main(java.lang.String[]);
}

# The root shell starts the read-only configuration reader by name.
-keep class com.khandal.kshield.app.platform.root.RootConfigReader {
    public static void main(java.lang.String[]);
}
