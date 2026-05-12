package com.khiconjk.v112apiaudit;

import android.Manifest;
import android.accounts.Account;
import android.accounts.AccountManager;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.provider.Settings;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.WebView;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

public class MainActivity extends Activity {
    private static final String TAG = "V112_API_AUDIT";
    private final StringBuilder report = new StringBuilder();
    private final SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);

    private long nowMs;
    private long elapsedMs;
    private long uptimeMs;
    private long fakeBootBaseMs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        TextView tv = new TextView(this);
        tv.setTextSize(11);
        tv.setPadding(22, 22, 22, 22);
        ScrollView sv = new ScrollView(this);
        sv.addView(tv);
        setContentView(sv);

        try {
            runAudit();
        } catch (Throwable t) {
            line("FATAL=" + Log.getStackTraceString(t));
        }

        writeReport();
        tv.setText(report.toString());
        Log.i(TAG, "REPORT_FILE=/data/data/" + getPackageName() + "/files/v112_api_audit_report.txt");
        Log.i(TAG, "DONE");
    }

    private void runAudit() {
        nowMs = System.currentTimeMillis();
        elapsedMs = SystemClock.elapsedRealtime();
        uptimeMs = SystemClock.uptimeMillis();
        fakeBootBaseMs = nowMs - elapsedMs;

        line("===== V112 EXTENDED API AUDIT =====");
        line("package=" + getPackageName());
        line("now_ms=" + nowMs + " [" + fmtMs(nowMs) + "]");
        line("elapsedRealtime_ms=" + elapsedMs + " [" + dhms(elapsedMs) + "]");
        line("uptimeMillis_ms=" + uptimeMs + " [" + dhms(uptimeMs) + "]");
        line("fakeBootBase_ms=now-elapsed=" + fakeBootBaseMs + " [" + fmtMs(fakeBootBaseMs) + "]");
        line("elapsed_minus_uptime_ms=" + (elapsedMs - uptimeMs));
        line("");

        checkBuildAndBootProps();
        checkProcSurface();
        checkSettingsScan();
        checkDeviceConfig();
        checkAccountManager();
        checkMediaStore();
        checkWebViewAndProfile();
        verdictHints();
    }

    private void checkBuildAndBootProps() {
        line("===== BUILD / VERIFIED BOOT / ATTESTATION-LIKE PROPS =====");
        line("Build.FINGERPRINT=" + Build.FINGERPRINT);
        line("Build.BOOTLOADER=" + Build.BOOTLOADER);
        line("Build.BRAND=" + Build.BRAND);
        line("Build.DEVICE=" + Build.DEVICE);
        line("Build.MODEL=" + Build.MODEL);
        line("Build.PRODUCT=" + Build.PRODUCT);
        line("Build.VERSION.RELEASE=" + Build.VERSION.RELEASE);
        line("Build.VERSION.SECURITY_PATCH=" + Build.VERSION.SECURITY_PATCH);
        String[] props = new String[] {
                "ro.boot.verifiedbootstate",
                "ro.boot.vbmeta.device_state",
                "ro.boot.flash.locked",
                "ro.boot.veritymode",
                "ro.boot.warranty_bit",
                "ro.boot.efuse",
                "ro.boot.bootloader",
                "ro.boot.rollback_index",
                "ro.boot.rollback_index.location",
                "ro.build.date.utc",
                "ro.build.fingerprint",
                "ro.system.build.fingerprint",
                "ro.vendor.build.fingerprint",
                "ro.product.first_api_level",
                "ro.vendor.api_level"
        };
        for (String p : props) {
            line("getprop." + p + "=" + shell("getprop " + p, 2000).trim());
        }
        line("");
    }

    private void checkProcSurface() {
        line("===== PROC APP-LEVEL SURFACE =====");
        line("/proc/uptime=" + readSmallFile("/proc/uptime", 2048));
        line("/proc/stat.btime=" + grepFile("/proc/stat", "btime"));
        line("/proc/self/stat=" + readSmallFile("/proc/self/stat", 4096));
        line("/proc/1/stat=" + readSmallFile("/proc/1/stat", 4096));
        line("/proc/version=" + readSmallFile("/proc/version", 2048));
        line("");
    }

    private void checkSettingsScan() {
        line("===== SETTINGS SCAN WIDE =====");
        scanSettingsUri("system", Settings.System.CONTENT_URI);
        scanSettingsUri("secure", Settings.Secure.CONTENT_URI);
        scanSettingsUri("global", Settings.Global.CONTENT_URI);
        line("--- direct sensitive keys ---");
        directSetting("global", "boot_count");
        directSetting("global", "Phenotype_boot_count");
        directSetting("global", "battery_estimates_last_update_time");
        directSetting("global", "network_watchlist_last_report_time");
        directSetting("secure", "permission_revocation_first_enabled_timestamp_ms");
        directSetting("secure", "biometrics_strong_enroll_timestamp");
        directSetting("secure", "lock_screen_locking_enabled");
        line("");
    }

    private void scanSettingsUri(String name, Uri uri) {
        Cursor c = null;
        int matched = 0;
        int total = 0;
        try {
            c = getContentResolver().query(uri, null, null, null, null);
            if (c == null) {
                line("settings." + name + ".query=null");
                return;
            }

            int nameIdx = c.getColumnIndex("name");
            int valueIdx = c.getColumnIndex("value");
            while (c.moveToNext()) {
                total++;
                String k = nameIdx >= 0 ? c.getString(nameIdx) : "";
                String v = valueIdx >= 0 ? c.getString(valueIdx) : "";
                if (isInterestingKey(k)) {
                    matched++;
                    line("settings." + name + "." + k + "=" + safeVal(v));
                }
            }
            line("settings." + name + ".total=" + total + " matched=" + matched);
        } catch (Throwable t) {
            line("settings." + name + ".query=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        } finally {
            if (c != null) c.close();
        }
    }

    private void directSetting(String table, String key) {
        try {
            String v;
            if ("global".equals(table)) {
                v = Settings.Global.getString(getContentResolver(), key);
            } else if ("secure".equals(table)) {
                v = Settings.Secure.getString(getContentResolver(), key);
            } else {
                v = Settings.System.getString(getContentResolver(), key);
            }
            line("settings.direct." + table + "." + key + "=" + safeVal(v));
        } catch (Throwable t) {
            line("settings.direct." + table + "." + key + "=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        }
    }

    private void checkDeviceConfig() {
        line("===== DEVICECONFIG / PHENOTYPE-LIKE PUBLIC API =====");
        String[] namespaces = new String[] {
                "activity_manager",
                "alarm_manager",
                "app_standby",
                "battery_stats",
                "configuration",
                "connectivity",
                "device_idle",
                "jobscheduler",
                "namespace",
                "netd_native",
                "ota",
                "permissions",
                "privacy",
                "rollback",
                "runtime",
                "runtime_native",
                "runtime_native_boot",
                "settings_ui",
                "statsd_java",
                "storage_native_boot",
                "system_time",
                "telephony",
                "usage_stats"
        };

        for (String ns : namespaces) {
            scanDeviceConfigNamespace(ns);
        }
        line("");
    }

    private void scanDeviceConfigNamespace(String ns) {
        try {
            Class<?> dc = Class.forName("android.provider.DeviceConfig");
            Method getProps = dc.getMethod("getProperties", String.class, String[].class);
            Object props = getProps.invoke(null, ns, new String[0]);

            Method getKeyset = props.getClass().getMethod("getKeyset");
            @SuppressWarnings("unchecked")
            Set<String> keys = (Set<String>) getKeyset.invoke(props);
            if (keys == null) {
                line("deviceconfig." + ns + ".keys=null");
                return;
            }

            TreeSet<String> sorted = new TreeSet<>(keys);
            int matched = 0;
            Method getString = props.getClass().getMethod("getString", String.class, String.class);
            for (String k : sorted) {
                if (isInterestingKey(k)) {
                    matched++;
                    String v = (String) getString.invoke(props, k, null);
                    line("deviceconfig." + ns + "." + k + "=" + safeVal(v));
                }
            }
            line("deviceconfig." + ns + ".total=" + keys.size() + " matched=" + matched);
        } catch (Throwable t) {
            line("deviceconfig." + ns + "=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        }
    }

    private void checkAccountManager() {
        line("===== ACCOUNTMANAGER API =====");
        try {
            int gp = checkSelfPermissionCompat(Manifest.permission.GET_ACCOUNTS);
            int cp = checkSelfPermissionCompat(Manifest.permission.READ_CONTACTS);
            line("permission.GET_ACCOUNTS=" + gp);
            line("permission.READ_CONTACTS=" + cp);

            Account[] accounts = AccountManager.get(this).getAccounts();
            line("accounts_count=" + accounts.length);
            for (int i = 0; i < accounts.length && i < 30; i++) {
                Account a = accounts[i];
                line("account[" + i + "] type=" + a.type
                        + " name_redacted=" + redactAccount(a.name)
                        + " name_sha256_8=" + sha256_8(a.name));
            }
        } catch (Throwable t) {
            line("accounts=ERROR:" + Log.getStackTraceString(t));
        }
        line("");
    }

    private void checkMediaStore() {
        line("===== MEDIASTORE API TIMESTAMP SURFACE =====");
        line("permission.READ_EXTERNAL_STORAGE=" + checkSelfPermissionCompat(Manifest.permission.READ_EXTERNAL_STORAGE));
        if (Build.VERSION.SDK_INT >= 33) {
            line("permission.READ_MEDIA_IMAGES=" + checkSelfPermissionCompat("android.permission.READ_MEDIA_IMAGES"));
            line("permission.READ_MEDIA_VIDEO=" + checkSelfPermissionCompat("android.permission.READ_MEDIA_VIDEO"));
            line("permission.READ_MEDIA_AUDIO=" + checkSelfPermissionCompat("android.permission.READ_MEDIA_AUDIO"));
        }

        auditMediaUri("images", MediaStore.Images.Media.EXTERNAL_CONTENT_URI);
        auditMediaUri("video", MediaStore.Video.Media.EXTERNAL_CONTENT_URI);
        auditMediaUri("audio", MediaStore.Audio.Media.EXTERNAL_CONTENT_URI);
        if (Build.VERSION.SDK_INT >= 29) {
            auditMediaUri("downloads", MediaStore.Downloads.EXTERNAL_CONTENT_URI);
        }
        line("");
    }

    private void auditMediaUri(String label, Uri uri) {
        Cursor c = null;
        try {
            String[] projection = new String[] {
                    MediaStore.MediaColumns._ID,
                    MediaStore.MediaColumns.DISPLAY_NAME,
                    MediaStore.MediaColumns.DATE_ADDED,
                    MediaStore.MediaColumns.DATE_MODIFIED,
                    "date_taken",
                    MediaStore.MediaColumns.SIZE
            };

            c = getContentResolver().query(uri, projection, null, null, MediaStore.MediaColumns.DATE_MODIFIED + " DESC");
            if (c == null) {
                line("mediastore." + label + ".query=null");
                return;
            }

            int count = 0;
            long minAdded = Long.MAX_VALUE, maxAdded = 0;
            long minMod = Long.MAX_VALUE, maxMod = 0;
            long minTaken = Long.MAX_VALUE, maxTaken = 0;
            int shown = 0;

            int nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME);
            int addedIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_ADDED);
            int modIdx = c.getColumnIndex(MediaStore.MediaColumns.DATE_MODIFIED);
            int takenIdx = c.getColumnIndex("date_taken");
            int sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE);

            while (c.moveToNext()) {
                count++;
                String name = nameIdx >= 0 ? c.getString(nameIdx) : "";
                long addedSec = addedIdx >= 0 ? c.getLong(addedIdx) : 0;
                long modSec = modIdx >= 0 ? c.getLong(modIdx) : 0;
                long takenMs = takenIdx >= 0 ? c.getLong(takenIdx) : 0;
                long size = sizeIdx >= 0 ? c.getLong(sizeIdx) : -1;

                if (addedSec > 0) {
                    minAdded = Math.min(minAdded, addedSec * 1000L);
                    maxAdded = Math.max(maxAdded, addedSec * 1000L);
                }
                if (modSec > 0) {
                    minMod = Math.min(minMod, modSec * 1000L);
                    maxMod = Math.max(maxMod, modSec * 1000L);
                }
                if (takenMs > 0) {
                    minTaken = Math.min(minTaken, takenMs);
                    maxTaken = Math.max(maxTaken, takenMs);
                }

                if (shown < 12) {
                    line("mediastore." + label + ".row[" + shown + "]"
                            + " name_sha256_8=" + sha256_8(name)
                            + " size=" + size
                            + " added=" + fmtMs(addedSec * 1000L)
                            + " modified=" + fmtMs(modSec * 1000L)
                            + " taken=" + fmtMs(takenMs)
                            + " added_delta_fakeBoot_ms=" + delta(addedSec * 1000L, fakeBootBaseMs)
                            + " modified_delta_fakeBoot_ms=" + delta(modSec * 1000L, fakeBootBaseMs)
                            + " taken_delta_fakeBoot_ms=" + delta(takenMs, fakeBootBaseMs));
                    shown++;
                }
            }

            line("mediastore." + label + ".count=" + count);
            line("mediastore." + label + ".minAdded=" + fmtMaybe(minAdded) + " maxAdded=" + fmtMaybe(maxAdded));
            line("mediastore." + label + ".minModified=" + fmtMaybe(minMod) + " maxModified=" + fmtMaybe(maxMod));
            line("mediastore." + label + ".minTaken=" + fmtMaybe(minTaken) + " maxTaken=" + fmtMaybe(maxTaken));
        } catch (Throwable t) {
            line("mediastore." + label + "=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        } finally {
            if (c != null) c.close();
        }
    }

    private void checkWebViewAndProfile() {
        line("===== WEBVIEW / APP PROFILE TIMESTAMP SURFACE =====");
        try {
            CookieManager cm = CookieManager.getInstance();
            line("webview.CookieManager.acceptCookie=" + cm.acceptCookie());
        } catch (Throwable t) {
            line("webview.CookieManager=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        }

        try {
            WebView wv = new WebView(this);
            line("webview.version_userAgent_hash=" + sha256_8(wv.getSettings().getUserAgentString()));
            wv.destroy();
        } catch (Throwable t) {
            line("webview.init=ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage());
        }

        auditDir("own.dataDir", new File(getApplicationInfo().dataDir), 2, 80);
        auditDir("own.filesDir", getFilesDir(), 2, 80);
        auditPathAccess("chrome.dataDir", "/data/data/com.android.chrome");
        auditPathAccess("webview.current.dataDir", "/data/data/com.google.android.webview");
        auditPathAccess("android_webview.dataDir", "/data/data/com.android.webview");
        auditPathAccess("trill.webview", "/data/data/com.ss.android.ugc.trill/app_webview");
        auditPathAccess("shopee.dataDir", "/data/data/com.shopee.vn");
        line("");
    }

    private void auditPathAccess(String label, String path) {
        File f = new File(path);
        line(label + ".exists=" + f.exists()
                + " canRead=" + f.canRead()
                + " isDir=" + f.isDirectory()
                + " lastModified=" + fmtMs(f.lastModified())
                + " listCount=" + listCount(f));
    }

    private void auditDir(String label, File dir, int depth, int limit) {
        line(label + ".path=" + dir.getAbsolutePath()
                + " exists=" + dir.exists()
                + " canRead=" + dir.canRead()
                + " lastModified=" + fmtMs(dir.lastModified()));
        auditDirRecursive(label, dir, depth, limit, 0);
    }

    private int emittedDirLines = 0;

    private void auditDirRecursive(String label, File dir, int maxDepth, int limit, int depth) {
        if (dir == null || !dir.isDirectory() || !dir.canRead() || depth > maxDepth || emittedDirLines >= limit) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        Arrays.sort(files);
        for (File f : files) {
            if (emittedDirLines >= limit) return;
            emittedDirLines++;
            line(label + ".entry depth=" + depth
                    + " name_sha256_8=" + sha256_8(f.getName())
                    + " isDir=" + f.isDirectory()
                    + " size=" + (f.isFile() ? f.length() : -1)
                    + " lastModified=" + fmtMs(f.lastModified())
                    + " delta_fakeBoot_ms=" + delta(f.lastModified(), fakeBootBaseMs));
            if (f.isDirectory()) auditDirRecursive(label, f, maxDepth, limit, depth + 1);
        }
    }

    private void verdictHints() {
        line("===== V112 VERDICT HINTS =====");
        line("Good signs:");
        line("- proc uptime/btime align with fake uptime baseline");
        line("- settings sensitive keys are --/null, not numbers");
        line("- DeviceConfig timestamp-like keys are absent or neutral");
        line("- AccountManager does not expose old unexpected accounts");
        line("- MediaStore min/max timestamps do not reveal old device history, unless user intentionally has old media");
        line("- WebView/profile paths for other apps are inaccessible from normal app sandbox");
        line("If leak appears, patch only that exact surface in V113+.");
        line("===== DONE =====");
    }

    private boolean isInterestingKey(String k) {
        if (k == null) return false;
        String x = k.toLowerCase(Locale.US);
        return x.contains("time")
                || x.contains("timestamp")
                || x.contains("boot")
                || x.contains("count")
                || x.contains("first")
                || x.contains("last")
                || x.contains("install")
                || x.contains("update")
                || x.contains("rollback")
                || x.contains("watchlist")
                || x.contains("battery_estimate")
                || x.contains("phenotype");
    }

    private int checkSelfPermissionCompat(String perm) {
        try {
            if (Build.VERSION.SDK_INT >= 23) {
                return checkSelfPermission(perm);
            }
            return PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return 999;
        }
    }

    private String safeVal(String v) {
        if (v == null) return "null";
        if (v.length() > 120) return v.substring(0, 120) + "...";
        return v;
    }

    private String redactAccount(String s) {
        if (s == null) return "null";
        int at = s.indexOf('@');
        if (at > 0) {
            String domain = s.substring(at + 1);
            String prefix = s.substring(0, Math.min(2, at));
            return prefix + "***@" + domain;
        }
        if (s.length() <= 2) return "**";
        return s.substring(0, 2) + "***";
    }

    private String sha256_8(String s) {
        try {
            if (s == null) s = "null";
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4 && i < d.length; i++) {
                sb.append(String.format(Locale.US, "%02x", d[i] & 0xff));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "hasherr";
        }
    }

    private String fmtMaybe(long ms) {
        if (ms == Long.MAX_VALUE || ms <= 0) return "--";
        return fmtMs(ms);
    }

    private String fmtMs(long ms) {
        if (ms <= 0) return "--";
        try {
            return fmt.format(new Date(ms));
        } catch (Throwable t) {
            return "ERR";
        }
    }

    private long delta(long a, long b) {
        if (a <= 0 || b <= 0) return -1;
        return Math.abs(a - b);
    }

    private String dhms(long ms) {
        long s = ms / 1000L;
        long d = s / 86400L;
        s %= 86400L;
        long h = s / 3600L;
        s %= 3600L;
        long m = s / 60L;
        s %= 60L;
        return d + "d" + h + "h" + m + "m" + s + "s";
    }

    private String readSmallFile(String path, int limit) {
        try {
            File f = new File(path);
            if (!f.exists()) return "NOT_FOUND";
            if (!f.canRead()) return "NO_READ";
            java.io.FileInputStream fis = new java.io.FileInputStream(f);
            byte[] buf = new byte[Math.min(limit, (int)Math.max(1, f.length() > 0 ? f.length() : limit))];
            int n = fis.read(buf);
            fis.close();
            if (n <= 0) return "";
            return new String(buf, 0, n, StandardCharsets.UTF_8).replace('\n', ' ').trim();
        } catch (Throwable t) {
            return "ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage();
        }
    }

    private String grepFile(String path, String prefix) {
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(path)));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith(prefix)) {
                    br.close();
                    return line;
                }
            }
            br.close();
            return "NOT_FOUND";
        } catch (Throwable t) {
            return "ERROR:" + t.getClass().getSimpleName() + ":" + t.getMessage();
        }
    }

    private int listCount(File f) {
        try {
            File[] arr = f.listFiles();
            return arr == null ? -1 : arr.length;
        } catch (Throwable t) {
            return -2;
        }
    }

    private String shell(String cmd, long timeoutMs) {
        StringBuilder sb = new StringBuilder();
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[] {"/system/bin/sh", "-c", cmd});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            long deadline = System.currentTimeMillis() + timeoutMs;
            String line;
            while (System.currentTimeMillis() < deadline && (line = br.readLine()) != null) {
                sb.append(line).append('\n');
                if (sb.length() > 4096) break;
            }
            try { p.destroy(); } catch (Throwable ignored) {}
        } catch (Throwable t) {
            sb.append("ERROR:").append(t.getClass().getSimpleName()).append(":").append(t.getMessage());
        }
        return sb.toString();
    }

    private void line(String s) {
        report.append(s).append('\n');
        Log.i(TAG, s);
    }

    private void writeReport() {
        try {
            File f = new File(getFilesDir(), "v112_api_audit_report.txt");
            FileOutputStream fos = new FileOutputStream(f, false);
            fos.write(report.toString().getBytes(StandardCharsets.UTF_8));
            fos.close();

            File extDir = getExternalFilesDir(null);
            if (extDir != null) {
                File ef = new File(extDir, "v112_api_audit_report.txt");
                FileOutputStream efos = new FileOutputStream(ef, false);
                efos.write(report.toString().getBytes(StandardCharsets.UTF_8));
                efos.close();
            }
        } catch (Throwable t) {
            Log.e(TAG, "writeReport failed", t);
        }
    }
}
