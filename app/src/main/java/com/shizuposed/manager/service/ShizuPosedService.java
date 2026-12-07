package com.shizuposed.manager.service;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.Service;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import android.provider.Settings;

import androidx.core.app.NotificationCompat;

import com.google.gson.Gson;
import com.shizuposed.manager.R;
import com.shizuposed.manager.ShizukuHelper;
import com.shizuposed.manager.ShizuPosedManagerApp;
import com.shizuposed.manager.core.MarkerCache;
import com.shizuposed.manager.core.ModuleLoader;
import com.shizuposed.manager.core.ProcessMonitor;
import com.shizuposed.manager.core.RootInjector;
import com.shizuposed.manager.model.HookedProcess;
import com.shizuposed.manager.model.ModuleInfo;
import com.shizuposed.manager.runtime.RuntimePrefs;
import com.shizuposed.manager.utils.FileUtils;
import com.shizuposed.manager.utils.Logger;
import com.shizuposed.manager.utils.ShellUtils;
import com.shizuposed.manager.stealth.SmartForegroundController;
import com.shizuposed.manager.stealth.XStealthPrefs;
import com.shizuposed.manager.runtime.SyskuController;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.InputStream;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public class ShizuPosedService extends Service {
    private static final String CHANNEL_ID = "shizuposed_service";
    private static final String CHANNEL_NAME = "ShizuPosed Service";
    private static final String SMART_FG_STATE_FILE = "smart_fg_state";
    private static final int NOTIFICATION_ID = 1001;

    private static final String SHELL_BASE_FILE = ".shell_base";

    /**
     * Handoff file read by XposedHook.resolveShellBaseFromProperty() when the
     * payload is loaded via ptrace into an already-running process (uid=1000).
     * Written as root (world-readable) before every injectProcessViaRoot() call.
     * This path must match XposedHook.HANDOFF_FILE exactly.
     */
    private static final String HANDOFF_FILE = "/data/local/tmp/.szp_base";

    public static final String ACTION_REPUSH_MODULES =
        "com.shizuposed.manager.ACTION_REPUSH_MODULES";
    public static final String ACTION_LAUNCH_APP =
        "com.shizuposed.manager.ACTION_LAUNCH_APP";
    public static final String EXTRA_LAUNCH_PACKAGE = "package";

    public static final String ACTION_ENSURE_RUNNING =
        "com.shizuposed.manager.action.ENSURE_RUNNING";

    public static final String ACTION_DISABLE_DEV_SETTINGS =
        "com.shizuposed.manager.action.DISABLE_DEV_SETTINGS";

    public static final String ACTION_RESTORE_DEV_SETTINGS =
        "com.shizuposed.manager.action.RESTORE_DEV_SETTINGS";

    public static final String EXTRA_SMART_FG_PACKAGE = "smartFgPackage";

    public static final String ACTION_CLEAR_LOGS =
        "com.shizuposed.manager.ACTION_CLEAR_LOGS";
    public static final String ACTION_CLEAN_ALL =
        "com.shizuposed.manager.ACTION_CLEAN_ALL";

    public static final String ACTION_LAUNCH_RESULT =
        "com.shizuposed.manager.action.LAUNCH_RESULT";
    public static final String EXTRA_LAUNCH_OK  = "ok";
    public static final String EXTRA_LAUNCH_MSG = "message";
    public static final String EXTRA_LAUNCH_PKG = "package";

    public static final String MAINTENANCE_RESULT_PKG = "__logs__";

    private static final String[] SHELL_BASE_CANDIDATES = {
        "/data/user/0/com.android.shell/files/.syscall_cache",
        "/data/local/tmp/shizuposed",
    };

    private static final String SUB_DIR_LIBS    = "libs";
    private static final String SUB_DIR_MODULES = "modules";
    private static final String SUB_DIR_HOOKED  = "hooked";
    private static final String DEX_NAME        = "XposedHook.dex";
    private static final String LAUNCH_LOG      = "launch.log";

    private static final String LIB_AMIRU       = "libamiru.so";
    private static final String LIB_SHIZUPOSED  = "libshizuposed.so";
    private static final String LIB_XSTEALTH    = "libxstealth.so";
    private static final String LIB_XSTEALTH_NEXT = "libxstealth_next.so";
    private static final String LIB_SYSKU        = "libsysku.so";
    private static final String LIB_CALLSITE    = "libcallsite.so";
    private static final String LIB_XSTEALTH_BRIDGE = "libxstealth_bridge.so";

    private static final boolean REQUIRE_AUTHORIZATION = true;

    private static final String ABS_SH      = "/system/bin/sh";
    private static final String ABS_SETSID  = "/system/bin/setsid";
    private static final String ABS_NOHUP   = "/system/bin/nohup";

    private static final long BOOTSTRAP_MIN_WAIT_MS = 500L;
    private static final long BOOTSTRAP_MAX_WAIT_MS = 8000L;
    private static final long BOOTSTRAP_POLL_MS = 250L;

    private static final long FOREGROUND_CHECK_WINDOW_MS = 5_000L;

    private static volatile boolean sSpawnFormResolved = false;
    private static volatile boolean sSetsidAvailable = false;
    private static volatile boolean sNohupAvailable = false;
    private static volatile boolean sDisownAvailable = false;

    private String localStagingDexPath;
    private String localStagingModulesDir;
    private String localStagingLibDir;

    private static volatile boolean isServiceRunning = false;

    private static volatile String sResolvedShellBase = null;

    private Logger logger;
    private HandlerThread workerThread;
    private Handler workerHandler;
    private ProcessMonitor processMonitor;
    private ModuleLoader moduleLoader;
    private ShizukuHelper shizukuHelper;
    private final Gson gson = new Gson();

    private ExecutorService launchExecutor;

    private volatile String deployedDexHash = null;

    private final AtomicBoolean isRunning = new AtomicBoolean(false);
    private final AtomicBoolean xposedHookStarted = new AtomicBoolean(false);
    private final AtomicBoolean dexDeployed = new AtomicBoolean(false);
    private final AtomicBoolean libsDeployed = new AtomicBoolean(false);

    private final AtomicBoolean onAuthorizedDispatched = new AtomicBoolean(false);
    private final AtomicBoolean foregroundStarted = new AtomicBoolean(false);

    private final AtomicBoolean modulesPushed = new AtomicBoolean(false);
    private volatile long modulesPushedAt = 0L;

    private final AtomicBoolean workerSetupStarted = new AtomicBoolean(false);

    private final AtomicBoolean writeSecureSettingsChecked =
        new AtomicBoolean(false);

    private static volatile boolean sWriteSecureEffective = false;

    private final java.util.Set<String> inFlightLaunches =
        java.util.concurrent.ConcurrentHashMap.newKeySet();

    private final Map<String, PushedModuleEntry> pushedModules =
        new ConcurrentHashMap<>();

    private final Object pushLock = new Object();

    private static final class PushedModuleEntry {
        final long mtime;
        final long size;
        PushedModuleEntry(long mtime, long size) {
            this.mtime = mtime;
            this.size = size;
        }
    }

    // ═════════════════════════════════════════════════════════════════
    // SHELL BASE RESOLUTION
    // ═════════════════════════════════════════════════════════════════

    public static String getResolvedShellBase() {
        String b = sResolvedShellBase;
        if (b != null) return b;
        try {
            Context ctx = ShizuPosedManagerApp.getInstance();
            if (ctx != null) {
                File f = new File(ctx.getFilesDir(), SHELL_BASE_FILE);
                if (f.exists()) {
                    String diskBase = FileUtils.readFile(f);
                    if (diskBase != null && !diskBase.isEmpty()) {
                        String trimmed = diskBase.trim();
                        sResolvedShellBase = trimmed;
                        return trimmed;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return SHELL_BASE_CANDIDATES[0];
    }

    private String resolveShellBaseDir() {
        String cached = sResolvedShellBase;
        if (cached != null) return cached;
        if (shizukuHelper == null || !shizukuHelper.isAuthorized()) {
            return SHELL_BASE_CANDIDATES[0];
        }
        for (String base : SHELL_BASE_CANDIDATES) {
            if (probeWritable(base)) {
                logger.i("Shell base resolved: " + base);
                sResolvedShellBase = base;
                persistShellBase(base);
                return base;
            }
            logger.w("Shell base not writable: " + base);
        }
        logger.e("Neither shell base is writable — deploy will fail");
        sResolvedShellBase = SHELL_BASE_CANDIDATES[0];
        persistShellBase(SHELL_BASE_CANDIDATES[0]);
        return SHELL_BASE_CANDIDATES[0];
    }

    private void persistShellBase(String base) {
        if (base == null) return;
        try {
            File f = new File(getFilesDir(), SHELL_BASE_FILE);
            try (FileWriter w = new FileWriter(f, false)) { w.write(base); }
            f.setReadable(true, false);
        } catch (Throwable t) {
            if (logger != null) logger.w("Failed to persist shell base: " + t.getMessage());
        }
    }

    private boolean probeWritable(String base) {
        try {
            String probePath = base + "/.probe";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(
                "mkdir -p " + base + " && echo ok > " + probePath
                + " && rm -f " + probePath + " && echo READY");
            return r != null && r.isSuccess()
                && r.getStdoutString() != null
                && r.getStdoutString().contains("READY");
        } catch (Throwable t) {
            if (logger != null) logger.w("probeWritable(" + base + ") threw: " + t.getMessage());
            return false;
        }
    }

    private static String shellPath(String base, String sub)   { return base + "/" + sub; }
    private static String shellFile(String base, String name)  { return base + "/" + name; }

    // ═════════════════════════════════════════════════════════════════
    // HANDOFF FILE — root ptrace path base dir broadcast
    // ═════════════════════════════════════════════════════════════════

    /**
     * Write the manager's resolved shell base to HANDOFF_FILE via Shizuku.
     *
     * XposedHook.resolveShellBaseFromProperty() reads this file (priority 2)
     * when it has no -Dshizuposed.shell.base JVM property — which is always
     * the case when it is dlopen-loaded into an existing process via ptrace.
     *
     * Written world-readable (chmod 644) so uid=1000 (Dressroom, Settings)
     * can read it. Uses shizukuHelper (uid=0 binder channel) — NOT su,
     * which is not on PATH in the Shizuku execution context.
     */
    private void writeHandoffFile(String base) {
        if (base == null || base.isEmpty()) return;
        if (shizukuHelper == null || !shizukuHelper.isAuthorized()) {
            if (logger != null) logger.w("writeHandoffFile: Shizuku not authorized — skipping");
            return;
        }
        try {
            // printf is safer than echo for arbitrary strings.
            // base path contains no shell-special chars in practice, but
            // we escape single-quotes defensively.
            String safeBase = base.replace("'", "'\\''");
            String script = "printf '%s' '" + safeBase + "' > " + HANDOFF_FILE
                + " && chmod 644 " + HANDOFF_FILE;
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(
                ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r != null && r.isSuccess()) {
                if (logger != null) {
                    logger.i("Wrote handoff file: " + HANDOFF_FILE + " -> " + base);
                }
            } else {
                if (logger != null) {
                    logger.w("writeHandoffFile: command failed"
                        + (r != null ? ": " + r.getStderrString() : ""));
                }
            }
        } catch (Throwable t) {
            if (logger != null) {
                logger.w("writeHandoffFile threw: " + t.getMessage());
            }
        }
    }

    /**
     * Build a RootInjector.CommandRunner backed by shizukuHelper.
     *
     * RootInjector no longer calls Runtime.exec("su") — it takes a runner
     * callback so the caller decides how to reach uid=0.  Shizuku already
     * has a uid=0 binder channel and is the right way to run privileged
     * commands from this service.
     */
    private RootInjector.CommandRunner buildRootRunner() {
        return cmd -> {
            try {
                ShellUtils.CommandResult r = shizukuHelper.executeCommand(cmd);
                if (r == null) {
                    return new RootInjector.CommandRunner.Result(
                        false, "", "null result from Shizuku", -1);
                }
                return new RootInjector.CommandRunner.Result(
                    r.isSuccess(),
                    r.getStdoutString() != null ? r.getStdoutString() : "",
                    r.getStderrString() != null ? r.getStderrString() : "",
                    r.exitCode);
            } catch (Throwable t) {
                return new RootInjector.CommandRunner.Result(
                    false, "", t.getMessage() != null ? t.getMessage() : "threw", -1);
            }
        };
    }

    // ═════════════════════════════════════════════════════════════════
    // SPAWN-TOOL PROBING
    // ═════════════════════════════════════════════════════════════════

    private void probeSpawnTools() {
        if (sSpawnFormResolved) return;
        synchronized (ShizuPosedService.class) {
            if (sSpawnFormResolved) return;
            boolean setsid = false, nohup = false, disown = false;
            try {
                String probe =
                    "S=0; N=0; D=0; "
                    + "if command -v setsid >/dev/null 2>&1; then S=1; "
                    + "elif type setsid >/dev/null 2>&1; then S=1; fi; "
                    + "if command -v nohup >/dev/null 2>&1; then N=1; "
                    + "elif type nohup >/dev/null 2>&1; then N=1; fi; "
                    + "if command -v disown >/dev/null 2>&1; then D=1; "
                    + "elif type disown >/dev/null 2>&1; then D=1; fi; "
                    + "echo SETSID=$S NOHUP=$N DISOWN=$D";
                ShellUtils.CommandResult r = shizukuHelper.executeCommand(probe);
                if (r != null && r.getStdoutString() != null) {
                    String out = r.getStdoutString();
                    setsid = out.contains("SETSID=1");
                    nohup  = out.contains("NOHUP=1");
                    disown = out.contains("DISOWN=1");
                } else {
                    logger.w("probeSpawnTools: no output, assuming bare spawn");
                }
            } catch (Throwable t) {
                logger.w("probeSpawnTools threw: " + t.getMessage() + " — assuming bare spawn");
            }
            sSetsidAvailable = setsid;
            sNohupAvailable  = nohup;
            sDisownAvailable = disown;
            sSpawnFormResolved = true;
            logger.i("Spawn tools: setsid=" + setsid + " nohup=" + nohup + " disown=" + disown);
        }
    }

    private String buildSpawnPrefix() {
        if (!sSpawnFormResolved) probeSpawnTools();
        if (sSetsidAvailable) return ABS_SETSID + " -d";
        if (sNohupAvailable)  return ABS_NOHUP;
        logger.w("Neither setsid nor nohup available — using bare spawn.");
        return "";
    }

    // ═════════════════════════════════════════════════════════════════
    // AUTHORIZATION GATE
    // ═════════════════════════════════════════════════════════════════

    private boolean isAuthorizedNow() {
        try {
            ShizukuHelper helper = ShizukuHelper.getInstance(this);
            return helper.isAvailable() && helper.isAuthorized();
        } catch (Throwable t) {
            if (logger != null) logger.e("isAuthorizedNow failed: " + t.getMessage());
            return false;
        }
    }

    // ═════════════════════════════════════════════════════════════════
    // LIFECYCLE
    // ═════════════════════════════════════════════════════════════════

    @Override
    public void onCreate() {
        super.onCreate();
        isServiceRunning = true;
        createNotificationChannel();
        try {
            startForeground(NOTIFICATION_ID, buildNotification("Service running"));
            foregroundStarted.set(true);
        } catch (Throwable t) {
            foregroundStarted.set(false);
            android.util.Log.e("ShizuPosedService", "startForeground failed in onCreate", t);
            new Handler(Looper.getMainLooper()).postDelayed(() -> {
                try {
                    startForeground(NOTIFICATION_ID, buildNotification("Service running"));
                    foregroundStarted.set(true);
                } catch (Throwable t2) {
                    android.util.Log.e("ShizuPosedService", "startForeground retry failed", t2);
                }
            }, 200);
        }
        try { logger = Logger.getInstance(this); }
        catch (Throwable t) { android.util.Log.e("ShizuPosedService", "Logger init failed", t); }
        if (logger != null) logger.i("ShizuPosedService creating...");
        if (REQUIRE_AUTHORIZATION && !isAuthorizedNow()) {
            if (logger != null) logger.w("onCreate: Shizuku not currently responsive — deferring deploy");
        }
        setupWorkerInfrastructure();
    }

    private synchronized void setupWorkerInfrastructure() {
        if (!workerSetupStarted.compareAndSet(false, true)) return;
        workerThread = new HandlerThread("ShizuPosedWorker", Process.THREAD_PRIORITY_BACKGROUND);
        workerThread.start();
        workerHandler = new Handler(workerThread.getLooper());
        launchExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ShizuPosed-launch");
            t.setDaemon(true);
            return t;
        });
        workerHandler.post(() -> {
            try {
                File externalDir = getExternalFilesDir(null);
                if (externalDir == null) { logger.w("External dir unavailable, using internal"); externalDir = getFilesDir(); }
                if (!externalDir.exists()) externalDir.mkdirs();
                localStagingDexPath    = new File(externalDir, "XposedHook.dex").getAbsolutePath();
                localStagingModulesDir = new File(externalDir, "modules").getAbsolutePath();
                new File(localStagingModulesDir).mkdirs();
                localStagingLibDir     = new File(externalDir, "libs").getAbsolutePath();
                new File(localStagingLibDir).mkdirs();
                logger.i("Local staging dex:  " + localStagingDexPath);
                logger.i("Local staging mods: " + localStagingModulesDir);
                logger.i("Local staging libs: " + localStagingLibDir);
                initComponents();
                String shellBase = resolveShellBaseDir();
                logger.i("Shell base:         " + shellBase);
                reconcilePendingSmartFgState();
                ensureWriteSecureSettingsGranted();
                if (shizukuHelper.isAuthorized()) {
                    probeSpawnTools();
                    startServiceInternal();
                } else {
                    logger.i("ShizuPosed: worker ready, waiting for Shizuku authorization");
                }
                logger.i("ShizuPosedService setup complete");
            } catch (Throwable t) {
                logger.e("setupWorkerInfrastructure failed: " + t.getMessage());
                workerSetupStarted.set(false);
            }
        });
    }

    private boolean isAuthorizedAction(String action) {
        if (action == null) return false;
        ShizuPosedManagerApp app = ShizuPosedManagerApp.getInstance();
        if (app != null && action.equals(ShizuPosedManagerApp.actionShizukuAuthorized())) return true;
        return action.equals("com.shizuposed.manager.ACTION_SHIZUKU_AUTHORIZED");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try { startForeground(NOTIFICATION_ID, buildNotification("Service running")); foregroundStarted.set(true); }
        catch (Throwable t) { android.util.Log.e("ShizuPosedService", "startForeground failed in onStartCommand", t); }
        isServiceRunning = true;
        if (workerHandler == null) setupWorkerInfrastructure();
        if (workerHandler == null) {
            if (intent != null && isAuthorizedAction(intent.getAction()) && logger != null)
                logger.i("ACTION_SHIZUKU_AUTHORIZED arrived before worker ready");
            return START_NOT_STICKY;
        }
        if (intent != null) {
            String action = intent.getAction();
            if (action == null) return START_NOT_STICKY;
            if (isAuthorizedAction(action)) {
                logger.i("ACTION_SHIZUKU_AUTHORIZED received");
                onShizukuAuthorized();
                return START_NOT_STICKY;
            }
            switch (action) {
                case ACTION_ENSURE_RUNNING:
                    logger.i("ACTION_ENSURE_RUNNING received");
                    onEnsureRunning();
                    break;
                case ACTION_DISABLE_DEV_SETTINGS: {
                    final String pkg = intent.getStringExtra(EXTRA_SMART_FG_PACKAGE);
                    logger.i("ACTION_DISABLE_DEV_SETTINGS for " + pkg);
                    workerHandler.post(() -> { try { logger.i("smart-fg disable: " + disableDevSettings(pkg)); } catch (Throwable t) { logger.w("smart-fg disable threw: " + t.getMessage()); } });
                    break;
                }
                case ACTION_RESTORE_DEV_SETTINGS: {
                    final String pkg = intent.getStringExtra(EXTRA_SMART_FG_PACKAGE);
                    logger.i("ACTION_RESTORE_DEV_SETTINGS for " + pkg);
                    workerHandler.post(() -> { try { logger.i("smart-fg restore: " + restoreDevSettings(pkg)); } catch (Throwable t) { logger.w("smart-fg restore threw: " + t.getMessage()); } });
                    break;
                }
                case ACTION_LAUNCH_APP: {
                    final String target = intent.getStringExtra(EXTRA_LAUNCH_PACKAGE);
                    if (target != null) {
                        logger.i("ACTION_LAUNCH_APP received for " + target);
                        launchExecutor.execute(() -> {
                            AtomicBoolean sent = new AtomicBoolean(false);
                            String failReason = null;
                            boolean ok = false;
                            try { ok = launchAppUnderShizuPosed(target, sent); }
                            catch (Throwable t) { failReason = t.getMessage(); logger.e("launchAppUnderShizuPosed threw: " + t.getMessage()); }
                            if (!ok && failReason == null) failReason = "launch returned false — see Logs tab";
                            broadcastOnce(target, sent, ok, failReason);
                        });
                    } else {
                        logger.w("ACTION_LAUNCH_APP without EXTRA_LAUNCH_PACKAGE");
                    }
                    break;
                }
                case ACTION_REPUSH_MODULES:
                    logger.i("ACTION_REPUSH_MODULES received");
                    workerHandler.post(() -> { if (ensurePayloadReady()) pushModulesToShellDir(moduleLoader.loadModules()); });
                    break;
                case ACTION_CLEAR_LOGS:
                    logger.i("ACTION_CLEAR_LOGS received");
                    workerHandler.post(() -> broadcastMaintenanceResult(clearShellSideLogs()));
                    break;
                case ACTION_CLEAN_ALL:
                    logger.i("ACTION_CLEAN_ALL received");
                    workerHandler.post(() -> broadcastMaintenanceResult(cleanAllCaches()));
                    break;
                default:
                    logger.d("onStartCommand: unknown action " + action);
                    break;
            }
        }
        return START_NOT_STICKY;
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    @Override
    public void onDestroy() {
        if (logger != null) logger.i("ShizuPosedService destroying...");
        isRunning.set(false);
        isServiceRunning = false;
        if (processMonitor != null) processMonitor.stopMonitoring();
        if (launchExecutor != null) { launchExecutor.shutdownNow(); launchExecutor = null; }
        if (workerThread != null) workerThread.quitSafely();
        if (foregroundStarted.getAndSet(false)) { try { stopForeground(STOP_FOREGROUND_REMOVE); } catch (Throwable ignored) {} }
        onAuthorizedDispatched.set(false);
        workerSetupStarted.set(false);
        try { ShizuPosedManagerApp app = ShizuPosedManagerApp.getInstance(); if (app != null) app.onServiceDestroyed(); } catch (Throwable ignored) {}
        super.onDestroy();
    }

    // ═════════════════════════════════════════════════════════════════
    // ENSURE RUNNING
    // ═════════════════════════════════════════════════════════════════

    private void onEnsureRunning() {
        if (logger != null) logger.i("onEnsureRunning: isRunning=" + isRunning.get() + " workerHandler=" + (workerHandler != null ? "ready" : "null") + " authorized=" + (shizukuHelper != null && shizukuHelper.isAuthorized()));
        if (workerHandler == null) { setupWorkerInfrastructure(); return; }
        if (shizukuHelper == null || !shizukuHelper.isAuthorized()) { if (logger != null) logger.i("onEnsureRunning: Shizuku not authorized — deferring"); return; }
        workerHandler.post(() -> {
            try {
                if (ensurePayloadReady()) pushModulesToShellDir(moduleLoader.loadModules());
                startServiceInternal();
                onAuthorizedDispatched.set(false);
                if (logger != null) logger.i("onEnsureRunning: service restarted");
            } catch (Throwable t) {
                if (logger != null) logger.e("onEnsureRunning worker failed: " + t.getMessage());
            }
        });
    }

    private void reconcilePendingSmartFgState() {
        File stateFile = new File(getFilesDir(), SMART_FG_STATE_FILE);
        if (!stateFile.exists()) return;
        boolean deleted = stateFile.delete();
        if (logger != null) logger.i("startup: deleting stale smart-fg state file (deleted=" + deleted + ")");
    }

    private String disableDevSettings(String pkg) {
        boolean hideAdbPref = XStealthPrefs.isHideAdb(this);
        boolean wantAdb = hideAdbPref && sWriteSecureEffective;
        if (!wantAdb) { if (logger != null) logger.i("smart-fg gate: skipping adb_enabled write"); return "adb_enabled gated"; }
        try {
            String currentAdb = readGlobalSetting("adb_enabled");
            if (currentAdb == null) currentAdb = "1";
            String currentAdbWifi = readGlobalSetting("adb_wifi_enabled");
            boolean hasAdbWifi = currentAdbWifi != null;
            boolean okAdb = writeGlobalSetting("adb_enabled", "0");
            boolean okAdbWifi = !hasAdbWifi || writeGlobalSetting("adb_wifi_enabled", "0");
            if (!okAdb || !okAdbWifi) { if (logger != null) logger.w("smart-fg: disable failed for " + pkg); return "write failed"; }
            if (logger != null) logger.i("smart-fg: disabled adb_enabled for " + pkg + " (was " + currentAdb + ")");
            return "disabled (no restore)";
        } catch (Throwable t) { if (logger != null) logger.w("smart-fg: disable failed: " + t.getMessage()); return "error: " + t.getMessage(); }
    }

    private String restoreDevSettings(String pkg) {
        try { File f = new File(getFilesDir(), SMART_FG_STATE_FILE); if (f.exists()) f.delete(); } catch (Throwable ignored) {}
        if (logger != null) logger.i("smart-fg: restore for " + pkg + " is a no-op");
        return "no-op";
    }

    private String readGlobalSetting(String key) {
        try { String v = Settings.Global.getString(getContentResolver(), key); if (v != null) return v; }
        catch (Throwable t) { logger.d("readGlobalSetting failed for " + key + ": " + t.getMessage()); }
        return null;
    }

    private boolean writeGlobalSetting(String key, String value) {
        try {
            int iv = -1; boolean isInt = true;
            try { iv = Integer.parseInt(value); } catch (NumberFormatException e) { isInt = false; }
            boolean ok = isInt ? Settings.Global.putInt(getContentResolver(), key, iv)
                               : Settings.Global.putString(getContentResolver(), key, value);
            if (!ok) { logger.w("writeGlobalSetting returned false for " + key); return false; }
            if (!sWriteSecureEffective) { sWriteSecureEffective = true; logger.i("writeGlobalSetting: direct path effective"); }
            String after = readGlobalSetting(key);
            if (after != null && !after.equals(value)) logger.w("writeGlobalSetting: " + key + " did not stick — read back=" + after);
            return true;
        } catch (SecurityException se) { sWriteSecureEffective = false; logger.w("writeGlobalSetting denied for " + key + ": " + se.getMessage()); return false; }
        catch (Throwable t) { sWriteSecureEffective = false; logger.w("writeGlobalSetting threw for " + key + ": " + t.getMessage()); return false; }
    }

    private void ensureWriteSecureSettingsGranted() {
        if (!writeSecureSettingsChecked.compareAndSet(false, true)) return;
        if (!shizukuHelper.isAuthorized()) { writeSecureSettingsChecked.set(false); return; }
        String pkg = getPackageName();
        try {
            ShellUtils.CommandResult r = shizukuHelper.executeCommand("pm grant " + pkg + " android.permission.WRITE_SECURE_SETTINGS");
            if (r != null && r.isSuccess()) logger.i("bootstrap: pm grant WRITE_SECURE_SETTINGS succeeded");
            else logger.w("bootstrap: pm grant WRITE_SECURE_SETTINGS returned non-zero");
        } catch (Throwable t) { logger.w("bootstrap: pm grant WRITE_SECURE_SETTINGS failed: " + t.getMessage()); }
        try {
            final String probeKey = "wifi_sleep_policy";
            String current = Settings.Global.getString(getContentResolver(), probeKey);
            int value = 2; try { if (current != null) value = Integer.parseInt(current); } catch (NumberFormatException ignored) {}
            boolean ok = Settings.Global.putInt(getContentResolver(), probeKey, value);
            if (ok) { sWriteSecureEffective = true; logger.i("bootstrap: direct write probe succeeded"); }
            else { logger.w("bootstrap: direct write probe returned false"); }
        } catch (SecurityException se) { sWriteSecureEffective = false; logger.w("bootstrap: direct write probe denied: " + se.getMessage()); }
        catch (Throwable t) { sWriteSecureEffective = false; logger.w("bootstrap: direct write probe threw: " + t.getMessage()); }
    }

    // ═════════════════════════════════════════════════════════════════
    // LAUNCH RESULT BROADCAST
    // ═════════════════════════════════════════════════════════════════

    private void broadcastOnce(String packageName, AtomicBoolean sent, boolean ok, String message) {
        if (!sent.compareAndSet(false, true)) return;
        broadcastLaunchResult(packageName, ok, message);
    }

    private void broadcastLaunchResult(String packageName, boolean ok, String message) {
        try {
            Intent i = new Intent(ACTION_LAUNCH_RESULT);
            i.putExtra(EXTRA_LAUNCH_PKG, packageName);
            i.putExtra(EXTRA_LAUNCH_OK, ok);
            if (message != null) i.putExtra(EXTRA_LAUNCH_MSG, message);
            i.setPackage(getPackageName());
            sendBroadcast(i);
            if (logger != null) logger.i("Broadcast launch result: pkg=" + packageName + " ok=" + ok + (message != null ? " msg=" + message : ""));
        } catch (Throwable t) { if (logger != null) logger.w("broadcastLaunchResult failed: " + t.getMessage()); }
    }

    private void broadcastMaintenanceResult(String message) {
        boolean ok = message != null && (message.startsWith("Shell logs cleared") || message.startsWith("All caches cleaned"));
        broadcastLaunchResult(MAINTENANCE_RESULT_PKG, ok, message);
    }

    // ═════════════════════════════════════════════════════════════════
    // MAINTENANCE
    // ═════════════════════════════════════════════════════════════════

    public String clearShellSideLogs() {
        try {
            if (!shizukuHelper.isAuthorized()) return "Shizuku not authorized";
            String base = resolveShellBaseDir();
            String logPath = shellFile(base, LAUNCH_LOG);
            String script = "rm -f \"" + logPath + "\"; rm -f " + base + "/*.log; rm -f " + base + "/*.log.old; rm -f " + base + "/hooked/*.tmp; echo CLEARED";
            String cmd = ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(cmd);
            if (r != null && r.isSuccess() && r.getStdoutString() != null && r.getStdoutString().contains("CLEARED")) {
                if (logger != null) logger.i("Shell-side logs cleared at " + base);
                return "Shell logs cleared";
            }
            if (logger != null) logger.w("clearShellSideLogs: command failed");
            return "Could not clear shell logs";
        } catch (Throwable t) { if (logger != null) logger.w("clearShellSideLogs threw: " + t.getMessage()); return "Error: " + t.getMessage(); }
    }

    public String diagnoseModuleActivation(String modulePackage) {
        StringBuilder sb = new StringBuilder();
        sb.append("Diagnostic for ").append(modulePackage).append("\n");
        try {
            List<ModuleInfo> all = moduleLoader.loadModules();
            ModuleInfo mi = null;
            for (ModuleInfo m : all) { if (m != null && modulePackage.equals(m.packageName)) { mi = m; break; } }
            sb.append("  In module list: ").append(mi != null ? "yes" : "NO").append("\n");
            if (mi == null) { sb.append("  → Module was not discovered.\n"); return sb.toString(); }
            sb.append("  Enabled: ").append(mi.enabled ? "yes" : "NO").append("\n");
            boolean dexOk = mi.cachedDexPath != null && new File(mi.cachedDexPath).exists();
            sb.append("  Cached dex: ").append(dexOk ? "present" : "MISSING").append("\n");
            int scoped = mi.hookedApps != null ? mi.hookedApps.size() : 0;
            sb.append("  Scoped to ").append(scoped).append(" app(s)");
            if (mi.hookAllApps) sb.append(" (all apps)");
            sb.append("\n");
            String authority = getStatusAuthority();
            sb.append("  Status authority: ").append(authority).append("\n");
        } catch (Throwable t) { sb.append("  Diagnostic failed: ").append(t.getMessage()).append("\n"); }
        return sb.toString();
    }

    public String cleanAllCaches() {
        try {
            if (!shizukuHelper.isAuthorized()) return "Shizuku not authorized";
            String base = resolveShellBaseDir();
            String libsDir = shellPath(base, SUB_DIR_LIBS);
            String modulesDir = shellPath(base, SUB_DIR_MODULES);
            String hookedDir = shellPath(base, SUB_DIR_HOOKED);
            String dexPath = shellFile(base, DEX_NAME);
            String script = "rm -f " + base + "/*.log; rm -f " + base + "/*.log.old; rm -f \"" + dexPath + "\"; rm -f " + libsDir + "/*.so; rm -f " + modulesDir + "/*; rm -f " + hookedDir + "/*; echo CLEANED";
            String cmd = ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(cmd);
            if (r != null && r.isSuccess() && r.getStdoutString() != null && r.getStdoutString().contains("CLEANED")) {
                dexDeployed.set(false); libsDeployed.set(false); modulesPushed.set(false); pushedModules.clear(); modulesPushedAt = 0L;
                if (logger != null) logger.i("All shell-side caches cleaned at " + base);
                return "All caches cleaned";
            }
            if (logger != null) logger.w("cleanAllCaches: command failed");
            return "Could not clean caches";
        } catch (Throwable t) { if (logger != null) logger.w("cleanAllCaches threw: " + t.getMessage()); return "Error: " + t.getMessage(); }
    }

    // ═════════════════════════════════════════════════════════════════
    // NOTIFICATION
    // ═════════════════════════════════════════════════════════════════

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            android.app.NotificationChannel channel = new android.app.NotificationChannel(CHANNEL_ID, CHANNEL_NAME, android.app.NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("ShizuPosed Manager service");
            channel.setShowBadge(false);
            android.app.NotificationManager manager = getSystemService(android.app.NotificationManager.class);
            if (manager != null) manager.createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(String text) {
        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("ShizuPosed Manager").setContentText(text)
            .setSmallIcon(R.drawable.ic_notification).setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true).setAutoCancel(false).setCategory(NotificationCompat.CATEGORY_SERVICE).build();
    }

    private void updateNotification(String status) {
        if (!foregroundStarted.get()) return;
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) manager.notify(NOTIFICATION_ID, buildNotification(status));
    }

    // ═════════════════════════════════════════════════════════════════
    // COMPONENT INIT
    // ═════════════════════════════════════════════════════════════════

    private void initComponents() {
        shizukuHelper = ShizukuHelper.getInstance(this);
        moduleLoader = ModuleLoader.getInstance(this);
        processMonitor = ProcessMonitor.getInstance(this);
        processMonitor.setShizuPosedService(this);
        logger.i("Components initialized");
    }

    // ═════════════════════════════════════════════════════════════════
    // LOCAL STAGING
    // ═════════════════════════════════════════════════════════════════

    private boolean stageDexLocally() {
        try {
            File staged = new File(localStagingDexPath);
            File parent = staged.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            byte[] assetBytes;
            try (InputStream is = getAssets().open("XposedHook.dex")) { assetBytes = readAllBytes(is); }
            catch (Exception e) { logger.e("stageDexLocally: cannot read asset: " + e.getMessage()); return false; }
            if (assetBytes.length == 0) { logger.e("stageDexLocally: asset is empty"); return false; }
            if (staged.exists() && staged.isFile() && staged.length() == assetBytes.length) {
                byte[] stagedBytes;
                try (InputStream is = new FileInputStream(staged)) { stagedBytes = readAllBytes(is); } catch (Exception e) { stagedBytes = null; }
                if (stagedBytes != null && java.util.Arrays.equals(stagedBytes, assetBytes)) {
                    logger.d("stageDexLocally: staged dex matches asset");
                    staged.setReadable(true, false);
                    return true;
                }
            }
            File tmp = new File(staged.getAbsolutePath() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) { fos.write(assetBytes); fos.flush(); try { fos.getFD().sync(); } catch (Throwable ignored) {} }
            if (staged.exists() && !staged.delete()) logger.w("stageDexLocally: could not delete old staged dex");
            if (!tmp.renameTo(staged)) { logger.e("stageDexLocally: rename failed"); tmp.delete(); return false; }
            staged.setReadable(true, false);
            logger.i("XposedHook.dex staged! Size: " + assetBytes.length + " bytes");
            return true;
        } catch (Exception e) { logger.e("stageDexLocally error: " + e.getMessage()); return false; }
    }

    private static byte[] readAllBytes(InputStream is) throws java.io.IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(8192);
        byte[] buf = new byte[8192]; int n;
        while ((n = is.read(buf)) > 0) out.write(buf, 0, n);
        return out.toByteArray();
    }

    private File stageNativeLib(String libName) {
        try {
            File src = new File(getApplicationInfo().nativeLibraryDir, libName);
            if (!src.exists()) { logger.w("stageNativeLib: source missing: " + src.getAbsolutePath()); return null; }
            File dst = new File(localStagingLibDir, libName);
            byte[] srcBytes = readFileBytes(src);
            if (srcBytes == null || srcBytes.length == 0) { logger.e("stageNativeLib: could not read source: " + src.getAbsolutePath()); return null; }
            if (dst.exists()) {
                byte[] dstBytes = readFileBytes(dst);
                if (dstBytes != null && java.util.Arrays.equals(srcBytes, dstBytes)) { dst.setReadable(true, false); logger.d("stageNativeLib: " + libName + " already staged"); return dst; }
            }
            File tmp = new File(dst.getAbsolutePath() + ".tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) { out.write(srcBytes); out.flush(); try { out.getFD().sync(); } catch (Throwable ignored) {} }
            if (dst.exists() && !dst.delete()) logger.w("stageNativeLib: could not delete old " + libName);
            if (!tmp.renameTo(dst)) { logger.e("stageNativeLib: rename failed for " + libName); tmp.delete(); return null; }
            dst.setReadable(true, false);
            logger.i("Staged " + libName + " (" + srcBytes.length + " bytes)");
            return dst;
        } catch (Throwable t) { logger.e("stageNativeLib(" + libName + ") failed: " + t.getMessage()); return null; }
    }

    private static byte[] readFileBytes(File f) {
        if (f == null || !f.exists() || !f.isFile()) return null;
        try (InputStream is = new FileInputStream(f)) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream((int) f.length());
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        } catch (Throwable t) { return null; }
    }

    // ═════════════════════════════════════════════════════════════════
    // DEX DEPLOYMENT
    // ═════════════════════════════════════════════════════════════════

    private boolean deployDexToShellDir() {
        if (!shizukuHelper.isAuthorized()) { logger.w("Cannot deploy dex: Shizuku not authorized"); return false; }
        if (!stageDexLocally()) return false;
        String base = resolveShellBaseDir();
        String dexPath = shellFile(base, DEX_NAME);
        String libsDir = shellPath(base, SUB_DIR_LIBS);
        String modulesDir = shellPath(base, SUB_DIR_MODULES);
        String hookedDir = shellPath(base, SUB_DIR_HOOKED);
        try {
            logger.i("Deploying XposedHook.dex to " + dexPath);
            ShellUtils.CommandResult mkdirResult = shizukuHelper.executeCommand("mkdir -p " + base);
            if (!mkdirResult.isSuccess()) { logger.e("Failed to create base dir: " + mkdirResult.getStderrString()); return false; }
            String copyCmd = ABS_SH + " -c 'cat \"" + localStagingDexPath + "\" > \"" + dexPath + "\"'";
            ShellUtils.CommandResult copyResult = shizukuHelper.executeCommand(copyCmd);
            if (!copyResult.isSuccess()) { logger.e("Failed to copy dex: " + copyResult.getStderrString()); return false; }
            shizukuHelper.executeCommand("chmod 755 " + dexPath);
            ShellUtils.CommandResult verify = shizukuHelper.executeCommand("test -s " + dexPath + " && echo OK");
            if (!verify.isSuccess() || !verify.getStdoutString().contains("OK")) { logger.e("Verification failed: dex not present"); return false; }
            shizukuHelper.executeCommand("mkdir -p " + libsDir);
            shizukuHelper.executeCommand("mkdir -p " + modulesDir);
            shizukuHelper.executeCommand("mkdir -p " + hookedDir);
            shizukuHelper.executeCommand("chmod 755 " + base + " " + libsDir + " " + modulesDir);
            shizukuHelper.executeCommand("chmod 777 " + hookedDir);
            logger.i("XposedHook.dex deployed to: " + dexPath);
            dexDeployed.set(true);
            try { deployedDexHash = assetHash("XposedHook.dex"); } catch (Throwable ignored) {}
            return true;
        } catch (Exception e) { logger.e("deployDexToShellDir error: " + e.getMessage()); return false; }
    }

    // ═════════════════════════════════════════════════════════════════
    // NATIVE LIBRARY DEPLOYMENT
    // ═════════════════════════════════════════════════════════════════

    public void undeploySyskuLibIfGateAbsent() {
        if (!shizukuHelper.isAuthorized()) return;
        String base = resolveShellBaseDir();
        if (base == null) return;
        if (isSyskuGateLive(base)) { logger.d("undeploySyskuLibIfGateAbsent: gate live — keeping .so"); return; }
        try {
            String libsDir = shellPath(base, SUB_DIR_LIBS);
            ShellUtils.CommandResult r = shizukuHelper.executeCommand("rm -f " + libsDir + "/" + LIB_SYSKU);
            if (r != null && r.isSuccess()) logger.i("libsysku.so removed from shell side — gate absent");
        } catch (Throwable t) { logger.w("undeploySyskuLibIfGateAbsent failed: " + t.getMessage()); }
    }

    private boolean deployNativeLibsToShellDir() {
        if (!shizukuHelper.isAuthorized()) { logger.w("Cannot deploy native libs: Shizuku not authorized"); return false; }
        String base = resolveShellBaseDir();
        String libsDir = shellPath(base, SUB_DIR_LIBS);
        try {
            logger.i("Deploying native libs to " + libsDir);
            ShellUtils.CommandResult mkdir = shizukuHelper.executeCommand("mkdir -p " + libsDir);
            if (!mkdir.isSuccess()) { logger.e("Failed to create shell lib dir: " + mkdir.getStderrString()); return false; }
            boolean amiruOk  = pushOneLib(LIB_AMIRU,          libsDir + "/" + LIB_AMIRU);
            boolean szpOk    = pushOneLib(LIB_SHIZUPOSED,     libsDir + "/" + LIB_SHIZUPOSED);
            boolean xsOk     = pushOneLib(LIB_XSTEALTH,       libsDir + "/" + LIB_XSTEALTH);
            boolean xsNextOk = pushOneLib(LIB_XSTEALTH_NEXT,  libsDir + "/" + LIB_XSTEALTH_NEXT);
            boolean csOk     = pushOneLib(LIB_CALLSITE,       libsDir + "/" + LIB_CALLSITE);
            boolean bridgeOk = pushOneLib(LIB_XSTEALTH_BRIDGE,libsDir + "/" + LIB_XSTEALTH_BRIDGE);
            boolean syskuOk = false, syskuAttempted = false;
            try {
                boolean syskuEnabled = SyskuController.readSyskuStateEnabled(base);
                if (syskuEnabled) {
                    syskuAttempted = true;
                    syskuOk = pushOneLib(LIB_SYSKU, libsDir + "/" + LIB_SYSKU);
                    if (!syskuOk) logger.w("libsysku.so push failed");
                } else {
                    shizukuHelper.executeCommand("rm -f " + libsDir + "/" + LIB_SYSKU);
                    logger.d("libsysku.so removed — state.json says disabled");
                }
            } catch (Throwable t) { logger.w("libsysku.so deploy check threw: " + t.getMessage()); }
            if (!amiruOk && !szpOk && !xsOk && !xsNextOk && !csOk) { logger.e("No native libs deployed"); return false; }
            if (!amiruOk)  logger.w("libamiru.so not deployed");
            if (!szpOk)    logger.w("libshizuposed.so not deployed");
            if (!xsOk)     logger.w("libxstealth.so not deployed");
            if (!xsNextOk) logger.w("libxstealth_next.so not deployed");
            if (!csOk)     logger.w("libcallsite.so not deployed");
            if (!bridgeOk) logger.w("libxstealth_bridge.so not deployed");
            if (syskuAttempted && !syskuOk) logger.w("libsysku.so not deployed");
            else if (!syskuAttempted) logger.i("libsysku.so skipped — gate.live absent (Sysku disabled or module not running)");
            logger.i("Native libs deployed to: " + libsDir);
            libsDeployed.set(true);
            return true;
        } catch (Exception e) { logger.e("deployNativeLibsToShellDir error: " + e.getMessage()); return false; }
    }

    private boolean isSyskuGateLive(String base) {
        if (base == null || base.isEmpty()) return false;
        String gatePath = base + "/sysku/gate.live";
        try {
            String script = "if [ -f \"" + gatePath + "\" ]; then echo TS=$(stat -c %Y \"" + gatePath + "\" 2>/dev/null || echo 0); echo SIZE=$(stat -c %s \"" + gatePath + "\" 2>/dev/null || echo 0); else echo TS=0; echo SIZE=0; fi";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r == null || !r.isSuccess() || r.getStdoutString() == null) { logger.d("isSyskuGateLive: stat failed"); return false; }
            long tsSec = 0, size = 0;
            for (String line : r.getStdoutString().split("\n")) {
                String t = line.trim();
                if (t.startsWith("TS=")) { try { tsSec = Long.parseLong(t.substring(3)); } catch (NumberFormatException ignored) {} }
                else if (t.startsWith("SIZE=")) { try { size = Long.parseLong(t.substring(5)); } catch (NumberFormatException ignored) {} }
            }
            if (tsSec <= 0 || size <= 0) { logger.d("isSyskuGateLive: gate.live missing or empty"); return false; }
            long ageMs = System.currentTimeMillis() - (tsSec * 1000L);
            if (ageMs < 0) { logger.d("isSyskuGateLive: gate mtime in future — assuming live"); return true; }
            if (ageMs > 5 * 60 * 1000L) { logger.d("isSyskuGateLive: gate.live stale"); return false; }
            return true;
        } catch (Throwable t) { logger.d("isSyskuGateLive threw: " + t.getMessage()); return false; }
    }

    private boolean pushOneLib(String libName, String dstPath) {
        File staged = stageNativeLib(libName);
        if (staged == null) return false;
        String copy = ABS_SH + " -c 'cat \"" + staged.getAbsolutePath() + "\" > \"" + dstPath + "\"'";
        ShellUtils.CommandResult r = shizukuHelper.executeCommand(copy);
        if (!r.isSuccess()) { logger.w("Failed to push " + libName + ": " + r.getStderrString()); return false; }
        shizukuHelper.executeCommand("chmod 755 " + dstPath);
        ShellUtils.CommandResult verify = shizukuHelper.executeCommand("test -s " + dstPath + " && echo OK");
        if (!verify.isSuccess() || !verify.getStdoutString().contains("OK")) { logger.w("Verification failed for " + libName + " at " + dstPath); return false; }
        return true;
    }

    // ═════════════════════════════════════════════════════════════════
    // PAYLOAD READINESS
    // ═════════════════════════════════════════════════════════════════

    public boolean ensureDexReady() {
        try {
            String currentHash = assetHash("XposedHook.dex");
            if (currentHash != null && deployedDexHash != null && !currentHash.equals(deployedDexHash)) {
                logger.i("ensureDexReady: XposedHook.dex asset changed — forcing redeploy");
                dexDeployed.set(false);
            }
        } catch (Throwable t) { logger.d("ensureDexReady: hash check failed: " + t.getMessage()); }
        if (dexDeployed.get()) return true;
        if (!shizukuHelper.isAuthorized()) { logger.w("ensureDexReady called but Shizuku not authorized yet"); return false; }
        boolean ok = deployDexToShellDir();
        if (ok) { try { deployedDexHash = assetHash("XposedHook.dex"); } catch (Throwable ignored) {} }
        return ok;
    }

    private String assetHash(String assetName) {
        try (InputStream is = getAssets().open(assetName)) {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) > 0) md.update(buf, 0, n);
            return hexOf(md.digest());
        } catch (Throwable t) { return null; }
    }

    public boolean ensurePayloadReady() {
        if (logger != null) logger.d("ensurePayloadReady: checking dex...");
        boolean dexOk = ensureDexReady();
        if (!dexOk) { if (logger != null) logger.w("ensurePayloadReady: dex not ready"); return false; }
        probeSpawnTools();
        if (nativeLibsPresentOnShell()) {
            libsDeployed.set(true);
            if (logger != null) logger.d("ensurePayloadReady: libs match APK — skipping deploy");
            return true;
        }
        if (logger != null) logger.i("ensurePayloadReady: libs differ or missing — deploying native libs...");
        libsDeployed.set(false);
        boolean ok = deployNativeLibsToShellDir();
        if (logger != null) logger.i("ensurePayloadReady: native lib deploy result=" + ok);
        return ok;
    }

    private boolean nativeLibsPresentOnShell() {
        String base = resolveShellBaseDir();
        String libsDir = shellPath(base, SUB_DIR_LIBS);

        boolean syskuExpected = false;
        try { syskuExpected = SyskuController.readSyskuStateEnabled(base); }
        catch (Throwable t) { logger.d("nativeLibsPresentOnShell: sysku state check failed, assuming disabled"); }

        String[] libs = {
            LIB_XSTEALTH,
            LIB_XSTEALTH_NEXT,
            LIB_XSTEALTH_BRIDGE,
            LIB_SHIZUPOSED,
            LIB_AMIRU,
            LIB_CALLSITE,
        };

        try {
            for (String lib : libs) {
                File apkCopy = new File(getApplicationInfo().nativeLibraryDir, lib);
                if (!apkCopy.exists()) { logger.d("nativeLibsPresentOnShell: " + lib + " not in APK — skipping"); continue; }
                String shellPath = libsDir + "/" + lib;
                String apkHash = sha256OfFile(apkCopy);
                String shellHash = sha256OfShellFile(shellPath);
                if (apkHash == null) { logger.d("nativeLibsPresentOnShell: cannot hash APK " + lib + " — assuming present"); continue; }
                if (shellHash == null) { logger.i("nativeLibsPresentOnShell: " + lib + " missing on shell side"); return false; }
                if (!apkHash.equals(shellHash)) {
                    logger.i("nativeLibsPresentOnShell: " + lib + " differs (apk=" + apkHash.substring(0, 8) + ", shell=" + shellHash.substring(0, 8) + ") — redeploy needed");
                    return false;
                }
            }

            if (syskuExpected) {
                File apkSysku = new File(getApplicationInfo().nativeLibraryDir, LIB_SYSKU);
                if (apkSysku.exists()) {
                    String apkHash = sha256OfFile(apkSysku);
                    String shellHash = sha256OfShellFile(libsDir + "/" + LIB_SYSKU);
                    if (apkHash != null) {
                        if (shellHash == null) { logger.i("nativeLibsPresentOnShell: libsysku.so missing on shell side"); return false; }
                        if (!apkHash.equals(shellHash)) {
                            logger.i("nativeLibsPresentOnShell: libsysku.so differs (apk=" + apkHash.substring(0, 8) + ", shell=" + shellHash.substring(0, 8) + ") — redeploy needed");
                            return false;
                        }
                    }
                }
            } else {
                logger.d("nativeLibsPresentOnShell: libsysku.so check skipped (Sysku disabled)");
            }

            logger.d("nativeLibsPresentOnShell: all required libraries match");
            return true;
        } catch (Throwable t) { logger.w("nativeLibsPresentOnShell threw: " + t.getMessage()); return false; }
    }

    private static String sha256OfFile(File f) {
        if (f == null || !f.exists() || !f.isFile()) return null;
        try (InputStream is = new FileInputStream(f)) {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) > 0) md.update(buf, 0, n);
            return hexOf(md.digest());
        } catch (Throwable t) { return null; }
    }

    private String sha256OfShellFile(String path) {
        try {
            String script = "cat \"" + path + "\" 2>/dev/null | sha256sum | awk '{print $1}'";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r == null || !r.isSuccess()) return null;
            String out = r.getStdoutString();
            if (out == null) return null;
            out = out.trim();
            return out.isEmpty() ? null : out;
        } catch (Throwable t) { return null; }
    }

    private static String hexOf(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) { sb.append(Character.forDigit((b >> 4) & 0xF, 16)); sb.append(Character.forDigit(b & 0xF, 16)); }
        return sb.toString();
    }

    // ═════════════════════════════════════════════════════════════════
    // MODULE PUSH
    // ═════════════════════════════════════════════════════════════════

    private boolean pushModulesToShellDir(List<ModuleInfo> modules) {
        if (!shizukuHelper.isAuthorized()) return false;
        synchronized (pushLock) {
            String base = resolveShellBaseDir();
            String modulesDir = shellPath(base, SUB_DIR_MODULES);
            try {
                shizukuHelper.executeCommand("mkdir -p " + modulesDir);
                shizukuHelper.executeCommand("chmod 755 " + base + " " + modulesDir);
                int pushed = 0, skipped = 0;
                for (ModuleInfo module : modules) {
                    if (module == null || !module.enabled) continue;
                    if (com.shizuposed.manager.stealth.XStealthModule.PACKAGE.equals(module.packageName)) continue;
                    File localDex = module.cachedDexPath != null ? new File(module.cachedDexPath) : null;
                    long srcMtime = localDex != null && localDex.exists() ? localDex.lastModified() : 0L;
                    long srcSize  = localDex != null && localDex.exists() ? localDex.length() : 0L;
                    PushedModuleEntry prev = pushedModules.get(module.packageName);
                    if (prev != null && prev.mtime == srcMtime && prev.size == srcSize && srcMtime > 0) { skipped++; continue; }
                    String json = gson.toJson(module);
                    File localJson = new File(localStagingModulesDir, module.packageName + ".json");
                    try (FileOutputStream fos = new FileOutputStream(localJson)) { fos.write(json.getBytes()); fos.flush(); }
                    localJson.setReadable(true, false);
                    String dstJson = modulesDir + "/" + module.packageName + ".json";
                    String copyJson = ABS_SH + " -c 'cat \"" + localJson.getAbsolutePath() + "\" > \"" + dstJson + "\"'";
                    ShellUtils.CommandResult r1 = shizukuHelper.executeCommand(copyJson);
                    if (!r1.isSuccess()) { logger.w("Failed to push JSON for " + module.packageName + ": " + r1.getStderrString()); continue; }
                    if (localDex != null && localDex.exists()) {
                        String dexToPush = localDex.getAbsolutePath();
                        if (com.shizuposed.manager.stealth.XStealthPrefs.isDexOptimizeEnabled(this)) {
                            String optimized = com.shizuposed.manager.utils.DexOptimizeWrapper.optimize(this, shizukuHelper, localDex.getAbsolutePath(), logger);
                            if (optimized != null) dexToPush = optimized;
                        }
                        String dstDex = modulesDir + "/" + module.packageName + ".dex";
                        String copyDex = ABS_SH + " -c 'cat \"" + dexToPush + "\" > \"" + dstDex + "\"'";
                        ShellUtils.CommandResult r2 = shizukuHelper.executeCommand(copyDex);
                        if (r2.isSuccess()) {
                            shizukuHelper.executeCommand("chmod 644 " + dstDex);
                            String patchedJson = json.replace(localDex.getAbsolutePath(), dstDex);
                            File patchedLocal = new File(localStagingModulesDir, module.packageName + ".json");
                            try (FileOutputStream fos = new FileOutputStream(patchedLocal)) { fos.write(patchedJson.getBytes()); fos.flush(); }
                            shizukuHelper.executeCommand(ABS_SH + " -c 'cat \"" + patchedLocal.getAbsolutePath() + "\" > \"" + dstJson + "\"'");
                        }
                    }
                    if (srcMtime > 0) pushedModules.put(module.packageName, new PushedModuleEntry(srcMtime, srcSize));
                    pushed++;
                }
                try { com.shizuposed.manager.stealth.XStealthStatusWriter.push(this, base, shizukuHelper, logger); }
                catch (Throwable t) { logger.w("XStealth config push failed: " + t.getMessage()); }
                logger.i("Pushed " + pushed + " module(s), skipped " + skipped + " unchanged (of " + modules.size() + ")");
                modulesPushed.set(true);
                modulesPushedAt = System.currentTimeMillis();
                return pushed > 0 || skipped > 0;
            } catch (Exception e) { logger.e("pushModulesToShellDir error: " + e.getMessage()); return false; }
        }
    }

    // ═════════════════════════════════════════════════════════════════
    // SERVICE STARTUP
    // ═════════════════════════════════════════════════════════════════

    private void startServiceInternal() {
        if (!isRunning.compareAndSet(false, true)) return;
        if (workerHandler == null) { logger.w("startServiceInternal: worker not ready"); isRunning.set(false); return; }
        workerHandler.post(() -> {
            try {
                logger.i("Starting ShizuPosed service...");
                List<ModuleInfo> modules = moduleLoader.loadModules();
                logger.i("Loaded " + modules.size() + " modules");
                if (shizukuHelper.isAuthorized()) {
                    logger.i("Shizuku authorized at startup — deploying payload...");
                    if (ensurePayloadReady()) pushModulesToShellDir(modules);
                } else {
                    logger.i("Shizuku not yet authorized — deploy deferred");
                }
                processMonitor.startMonitoring();
                logger.i("ShizuPosed service started successfully");
                updateNotification("Service running");
            } catch (Exception e) {
                logger.e("Failed to start service: " + e.getMessage());
                isRunning.set(false);
                updateNotification("Service error: " + e.getMessage());
            }
        });
    }

    private void prepareXposedHook() {
        if (!xposedHookStarted.compareAndSet(false, true)) return;
        if (!shizukuHelper.isAuthorized()) { logger.w("Shizuku not authorized, cannot prepare XposedHook"); xposedHookStarted.set(false); return; }
        if (!ensurePayloadReady()) { logger.e("Cannot prepare XposedHook without deployed payload"); xposedHookStarted.set(false); return; }
        if (!pushModulesToShellDir(moduleLoader.loadModules())) logger.w("No modules pushed to shell dir (nothing will hook)");
        logger.i("XposedHook ready (launcher will run on demand)");
        updateNotification("Ready");
    }

    public void onShizukuAuthorized() {
        if (!onAuthorizedDispatched.compareAndSet(false, true)) { if (logger != null) logger.d("onShizukuAuthorized() already dispatched — skipping"); return; }
        logger.i("onShizukuAuthorized() — deploying now");
        if (workerHandler == null) { onAuthorizedDispatched.set(false); return; }
        workerHandler.post(() -> {
            try {
                writeSecureSettingsChecked.set(false);
                ensureWriteSecureSettingsGranted();
                if (ensurePayloadReady()) prepareXposedHook();
                startServiceInternal();
            } catch (Throwable t) {
                logger.e("onShizukuAuthorized worker failed: " + t.getMessage());
                onAuthorizedDispatched.set(false);
            }
        });
    }

    public void resetAuthorizedDispatch() { onAuthorizedDispatched.set(false); }

    private boolean isMarkerPresent(String packageName) {
        if (packageName == null || packageName.isEmpty()) return false;
        try {
            String base = resolveShellBaseDir();
            String marker = shellPath(base, SUB_DIR_HOOKED) + "/" + packageName + ".json";
            String script = "test -f \"" + marker + "\" && echo YES || echo NO";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            return r != null && r.isSuccess() && r.getStdoutString() != null && r.getStdoutString().contains("YES");
        } catch (Throwable t) { if (logger != null) logger.d("isMarkerPresent(" + packageName + ") failed: " + t.getMessage()); return false; }
    }

    private boolean isTargetProcessPresent(String packageName) {
        if (packageName == null || packageName.isEmpty()) return false;
        final String needle = "com.shizuposed.manager.core.XposedHook " + packageName;
        try {
            String script = "command -v pgrep >/dev/null 2>&1 && pgrep -f -- '" + needle + "' >/dev/null 2>&1 && echo FOUND || true";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r != null && r.getStdoutString() != null && r.getStdoutString().contains("FOUND")) return true;
        } catch (Throwable t) { if (logger != null) logger.d("isTargetProcessPresent: pgrep tier failed: " + t.getMessage()); }
        try {
            String script = "for p in $(ps -A -o PID,NAME 2>/dev/null | grep -E 'app_process(64)?' | grep -v grep | awk '{print $1}'); do [ -r \"/proc/$p/cmdline\" ] || continue; if tr '\\0' ' ' < \"/proc/$p/cmdline\" 2>/dev/null | grep -qF -- '" + needle + "'; then echo FOUND; exit 0; fi; done; echo NOT_FOUND";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r != null && r.getStdoutString() != null) {
                String out = r.getStdoutString();
                if (out.contains("FOUND") && !out.contains("NOT_FOUND")) return true;
                if (out.contains("NOT_FOUND")) return false;
            }
        } catch (Throwable t) { if (logger != null) logger.d("isTargetProcessPresent: ps tier failed: " + t.getMessage()); }
        try {
            String script = "for d in /proc/[0-9]*; do [ -r \"$d/cmdline\" ] || continue; if tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null | grep -qF -- '" + needle + "'; then echo FOUND; exit 0; fi; done; echo NOT_FOUND";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r != null && r.getStdoutString() != null) return r.getStdoutString().contains("FOUND");
        } catch (Throwable t) { if (logger != null) logger.w("isTargetProcessPresent: /proc tier failed: " + t.getMessage()); }
        return false;
    }

    private int countTargetProcesses(String packageName) {
        if (packageName == null || packageName.isEmpty()) return 0;
        try {
            String script = "ps -A -o ARGS 2>/dev/null | grep -F -- ' " + packageName + "' | grep -Fv ' grep ' | wc -l";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + script.replace("'", "'\\''" ) + "'");
            if (r == null || r.getStdoutString() == null) return 0;
            String out = r.getStdoutString().trim();
            if (out.isEmpty()) return 0;
            return Integer.parseInt(out);
        } catch (Throwable t) { if (logger != null) logger.d("countTargetProcesses(" + packageName + ") failed: " + t.getMessage()); return 0; }
    }

    private String resolveLauncherComponent(String packageName) {
        try {
            ShellUtils.CommandResult r = shizukuHelper.executeCommand("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER " + packageName);
            return parseResolvedComponent(r);
        } catch (Throwable t) { logger.w("resolveLauncherComponent threw: " + t.getMessage()); return null; }
    }

    private String resolveMainComponent(String packageName) {
        try {
            ShellUtils.CommandResult r = shizukuHelper.executeCommand("cmd package resolve-activity --brief -a android.intent.action.MAIN " + packageName);
            return parseResolvedComponent(r);
        } catch (Throwable t) { logger.w("resolveMainComponent threw: " + t.getMessage()); return null; }
    }

    private String parseResolvedComponent(ShellUtils.CommandResult r) {
        if (r == null || !r.isSuccess() || r.getStdoutString() == null) return null;
        String resolved = r.getStdoutString().trim();
        for (String token : resolved.split("\\s+")) {
            String t = token.trim();
            if (t.contains("/") && !t.startsWith("priority=") && !t.startsWith("Intent") && !t.startsWith("-")) return t;
        }
        for (String line : resolved.split("\n")) {
            String t = line.trim();
            if (t.contains("/") && !t.startsWith("priority=") && !t.startsWith("Intent") && !t.startsWith("-")) return t;
        }
        logger.d("parseResolvedComponent: no component in output: " + resolved);
        return null;
    }

    public boolean launchAppUnderShizuPosed(String packageName, AtomicBoolean sent) {
        return launchAppUnderShizuPosed(packageName, sent, true, true);
    }
    public boolean launchAppUnderShizuPosed(String packageName, AtomicBoolean sent, boolean openUi) {
        return launchAppUnderShizuPosed(packageName, sent, openUi, true);
    }

    public boolean launchAppUnderShizuPosed(String packageName, AtomicBoolean sent, boolean openUi, boolean notifyUi) {
        if (!shizukuHelper.isAuthorized()) {
            logger.w("Shizuku not authorized, cannot launch " + packageName);
            if (notifyUi) broadcastOnce(packageName, sent, false, "Shizuku not authorized");
            return false;
        }
        if (!ensurePayloadReady()) {
            logger.e("Cannot launch " + packageName + ": payload not deployed");
            if (notifyUi) broadcastOnce(packageName, sent, false, "payload not deployed");
            return false;
        }
        if (!modulesPushed.get()) {
            if (logger != null) logger.i("launch: modules not yet pushed, pushing now");
            pushModulesToShellDir(moduleLoader.loadModules());
        } else {
            if (logger != null) logger.d("launch: modules already pushed (age=" + (System.currentTimeMillis() - modulesPushedAt) + "ms)");
        }
        String binary = shizukuHelper.getAppProcessBinary();
        if (binary == null) {
            logger.e("No usable app_process binary on this ROM.");
            updateNotification("app_process unavailable");
            if (notifyUi) broadcastOnce(packageName, sent, false, "no app_process binary");
            return false;
        }
        String base    = resolveShellBaseDir();
        String dexPath = shellFile(base, DEX_NAME);
        String libsDir = shellPath(base, SUB_DIR_LIBS);
        String logPath = shellFile(base, LAUNCH_LOG);
        try {
            int targetUid = -1;
            try { ApplicationInfo ai = getPackageManager().getApplicationInfo(packageName, 0); targetUid = ai.uid; } catch (Throwable ignored) {}
            int hookDelayMs = RuntimePrefs.getHookDelayMs(this);
            if (openUi) {
                try { logger.i("Force-stopping " + packageName + " before routed launch"); shizukuHelper.executeCommand("am force-stop " + packageName); Thread.sleep(300); }
                catch (Throwable t) { logger.w("force-stop failed for " + packageName + ": " + t.getMessage()); }
            }
            int beforeCount = countTargetProcesses(packageName);
            String spawnPrefix = buildSpawnPrefix();
            String inner =
                "unset CLASSPATH; "
                + "if [ -z \"$BOOTCLASSPATH\" ]; then "
                +   "BOOTCLASSPATH=$(strings /apex/com.android.art/etc/classpaths/bootclasspath.pb "
                +   "/system/etc/classpaths/bootclasspath.pb 2>/dev/null "
                +   "| grep -o \"/[^ ]*\\.jar\" | awk '!seen[$0]++' | paste -sd: -); "
                + "fi; "
                + "if [ -z \"$DEX2OATBOOTCLASSPATH\" ]; then DEX2OATBOOTCLASSPATH=\"$BOOTCLASSPATH\"; fi; "
                + "export BOOTCLASSPATH DEX2OATBOOTCLASSPATH; "
                + "( " + (spawnPrefix.isEmpty() ? "" : spawnPrefix + " ")
                + binary + " -Xverify:none -Xhidden-api-policy:enabled -Xcore-platform-api-policy:enabled "
                + "-Djava.class.path=" + dexPath + " "
                + "-Dshizuposed.shell.base=" + base + " "
                + "-Dshizuposed.shell.libs=" + libsDir + " "
                + "-Dshizuposed.hook.delay=" + hookDelayMs + " "
                + "-Dshizuposed.status.authority=" + getStatusAuthority() + " "
                + "-Dshizuposed.manager.package=" + getPackageName() + " "
                + "com.shizuposed.manager.core.XposedHook " + packageName + " 0 " + targetUid
                + " </dev/null >>" + logPath + " 2>&1 & ) >/dev/null 2>&1 < /dev/null &";
            String cmd = ABS_SH + " -c '" + inner.replace("'", "'\\''" ) + "'";
            logger.i("Launching " + packageName + " under ShizuPosed (openUi=" + openUi + ", binary=" + binary + ", uid=" + targetUid + ", spawn=" + (spawnPrefix.isEmpty() ? "bare" : spawnPrefix) + ", base=" + base + ")");
            ShellUtils.CommandResult result = shizukuHelper.executeCommand(cmd);
            if (result == null || !result.isSuccess()) {
                String err = (result != null) ? result.getStderrString() : "null result";
                logger.e(binary + " launch failed: " + err);
                if (notifyUi) broadcastOnce(packageName, sent, false, err);
                return false;
            }
            logger.i(binary + " spawn accepted for " + packageName);
            long waitStart = System.currentTimeMillis();
            long deadline = waitStart + BOOTSTRAP_MAX_WAIT_MS;
            boolean markerSeen = false, processSeen = false;
            long firstProcessAt = 0L, firstMarkerAt = 0L;
            try { Thread.sleep(BOOTSTRAP_MIN_WAIT_MS); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
            while (System.currentTimeMillis() < deadline) {
                if (!processSeen) { processSeen = isTargetProcessPresent(packageName); if (processSeen) firstProcessAt = System.currentTimeMillis(); }
                if (!markerSeen) { markerSeen = isMarkerPresent(packageName); if (markerSeen) firstMarkerAt = System.currentTimeMillis(); }
                if (markerSeen) break;
                if (processSeen && (System.currentTimeMillis() - firstProcessAt) > 2000L) break;
                try { Thread.sleep(BOOTSTRAP_POLL_MS); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
            }
            long elapsed = System.currentTimeMillis() - waitStart;
            if (markerSeen) logger.i("Bootstrap ready for " + packageName + " (marker at " + (firstMarkerAt - waitStart) + "ms, waited " + elapsed + "ms)");
            else if (processSeen) logger.i("Bootstrap process up for " + packageName + " (no marker after " + elapsed + "ms — proceeding)");
            else logger.w("Bootstrap not detected for " + packageName + " after " + elapsed + "ms — proceeding anyway");
            if (!openUi) {
                if (!markerSeen && !processSeen) {
                    logger.w("Spawn-only launch for " + packageName + " produced no marker and no live process");
                    if (notifyUi) broadcastOnce(packageName, sent, false, "bootstrap did not survive");
                    return false;
                }
                logger.i("Spawn-only launch for " + packageName + " — hooks installed (" + (markerSeen ? "marker present" : "process alive") + ")");
                if (notifyUi) broadcastOnce(packageName, sent, true, null);
                return true;
            }
            String component = resolveLauncherComponent(packageName);
            if (component == null) component = resolveMainComponent(packageName);
            boolean started = false; String startMethod = "none";
            if (component != null) {
                ShellUtils.CommandResult compResult = shizukuHelper.executeCommand("am start --user current -n " + component + " >/dev/null 2>&1");
                if (compResult != null && compResult.isSuccess()) { started = true; startMethod = "component:" + component; }
                else logger.w("am start -n " + component + " failed for " + packageName);
            }
            if (!started) {
                ShellUtils.CommandResult startResult = shizukuHelper.executeCommand("am start --user current -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p " + packageName + " >/dev/null 2>&1");
                if (startResult != null && startResult.isSuccess()) { started = true; startMethod = "launcher-intent-fallback"; }
            }
            if (started) {
                logger.i("UI opened for " + packageName + " via " + startMethod);
                try {
                    int afterCount = countTargetProcesses(packageName);
                    if (afterCount > beforeCount + 1) logger.w("AM START created a second process for " + packageName + " (before=" + beforeCount + ", after=" + afterCount + ")");
                    else logger.i("Process count stable for " + packageName + " (before=" + beforeCount + ", after=" + afterCount + ")");
                } catch (Throwable t) { logger.d("post-am-start process check failed: " + t.getMessage()); }
                if (notifyUi) broadcastOnce(packageName, sent, true, null);
                return true;
            } else {
                logger.w("Process for " + packageName + " is running, but no UI could be started.");
                if (notifyUi) broadcastOnce(packageName, sent, true, "process running (no launchable UI)");
                return true;
            }
        } catch (Exception e) {
            logger.e("launchAppUnderShizuPosed error: " + e.getMessage());
            if (notifyUi) broadcastOnce(packageName, sent, false, e.getMessage());
            return false;
        }
    }

    public boolean injectProcess(String packageName, int pid, int uid, List<ModuleInfo> modules) {
        if (packageName == null || packageName.isEmpty()) return false;
        if (!isRunning.get() || shizukuHelper == null || !shizukuHelper.isAuthorized()) {
            if (logger != null) logger.d("injectProcess: skipped " + packageName + " — service not ready or Shizuku unauthorized");
            return false;
        }
        if (!ensurePayloadReady()) { if (logger != null) logger.d("injectProcess: skipped " + packageName + " — payload not deployed"); return false; }
        if (uid < 10000) { if (logger != null) logger.d("injectProcess: " + packageName + " has uid " + uid + " (protected) — skipping"); return false; }
        if (!isPackageScoped(packageName)) { if (logger != null) logger.v("injectProcess: " + packageName + " not in any module's scope — skipping"); return false; }
        if (!inFlightLaunches.add(packageName)) { if (logger != null) logger.d("injectProcess: " + packageName + " launch already in flight — skipping"); return false; }
        try {
            if (isPackageAlreadyHooked(packageName)) { if (logger != null) logger.d("injectProcess: " + packageName + " already hooked — skipping"); return false; }
            if (logger != null) logger.i("injectProcess: spawning (no UI) for " + packageName + " (detected pid=" + pid + ", uid=" + uid + ")");
            AtomicBoolean sent = new AtomicBoolean(false);
            boolean ok = launchAppUnderShizuPosed(packageName, sent, false, false);
            if (!ok && logger != null) logger.w("injectProcess: spawn-only launch returned false for " + packageName);
            return ok;
        } catch (Throwable t) { if (logger != null) logger.e("injectProcess threw for " + packageName + ": " + t.getMessage()); return false; }
        finally { inFlightLaunches.remove(packageName); }
    }

    public void injectProcessViaRoot(String packageName, int pid, int uid, List<ModuleInfo> modules) {
        if (packageName == null || packageName.isEmpty()) return;
        if (modules == null || modules.isEmpty()) return;
        List<ModuleInfo> scoped = new java.util.ArrayList<>();
        for (ModuleInfo m : modules) { if (m != null && m.enabled && m.isAppHooked(packageName)) scoped.add(m); }
        if (scoped.isEmpty()) { if (logger != null) logger.v("injectProcessViaRoot: " + packageName + " not in any module scope — skipping"); return; }
        if (!ensurePayloadReady()) { if (logger != null) logger.w("injectProcessViaRoot: payload not ready for " + packageName); return; }
        final String base = resolveShellBaseDir();
        final String soPath = base + "/libs/libshizuposed.so";

        // For uid=1000 targets (platform_app domain): the shell's private dir is
        // inaccessible to uid=1000. Mirror everything the native xposed_init_thread
        // needs into /data/local/tmp/shizuposed which is world-accessible (rwxrwxrwx).
        // Write that path into the handoff file so the native code reads XposedHook.dex
        // and writes xposed.log / hooked/ markers from a path uid=1000 can reach.
        final String handoffBase;
        if (uid == 1000) {
            String tmpBase = SHELL_BASE_CANDIDATES[1]; // /data/local/tmp/shizuposed
            String setupCmd = ABS_SH + " -c 'mkdir -p " + tmpBase + "/libs " + tmpBase + "/modules " + tmpBase + "/hooked"
                + " && chmod -R 777 " + tmpBase
                + " && cp \"" + base + "/" + DEX_NAME + "\" \"" + tmpBase + "/" + DEX_NAME + "\""
                + " && chmod 644 \"" + tmpBase + "/" + DEX_NAME + "\""
                + " && cp " + base + "/libs/*.so " + tmpBase + "/libs/ 2>/dev/null"
                + " && chmod 644 " + tmpBase + "/libs/*.so 2>/dev/null"
                + " && echo OK'";
            ShellUtils.CommandResult mr = shizukuHelper.executeCommand(setupCmd);
            if (mr != null && mr.isSuccess() && mr.getStdoutString().contains("OK")) {
                if (logger != null) logger.i("injectProcessViaRoot: mirrored payload to " + tmpBase + " for uid=1000 target");
                handoffBase = tmpBase;
            } else {
                if (logger != null) logger.w("injectProcessViaRoot: mirror to tmpBase failed ("
                    + (mr != null ? mr.getStderrString() : "null") + "), falling back to " + base);
                handoffBase = base;
            }
        } else {
            handoffBase = base;
        }

        // Write the handoff file (via Shizuku, not su) so xposed_init_thread knows
        // which base dir to load XposedHook.dex from.  Must complete before inject().
        writeHandoffFile(handoffBase);

        // For uid=1000 targets: module dexes must be world-readable. Copy each
        // scoped module's dex from the shell dir into handoffBase/modules/ (chmod 644)
        // and update the JSON's cachedDexPath to that world-accessible location.
        // Also attempt to mirror to external storage as a secondary world-readable path.
        String shellModulesDir = base + "/" + SUB_DIR_MODULES;
        String modulesTarget = (uid == 1000) ? handoffBase + "/" + SUB_DIR_MODULES
                                             : shellModulesDir;
        for (ModuleInfo m : scoped) {
            // Source dex: shell dir copy written by pushModulesToShellDir
            String srcDex  = shellModulesDir + "/" + m.packageName + ".dex";
            String srcJson = shellModulesDir + "/" + m.packageName + ".json";
            String dstDex  = modulesTarget   + "/" + m.packageName + ".dex";
            String dstJson = modulesTarget   + "/" + m.packageName + ".json";

            if (uid == 1000 && !modulesTarget.equals(shellModulesDir)) {
                // Copy dex into world-accessible tmpBase/modules/
                ShellUtils.CommandResult cpDex = shizukuHelper.executeCommand(
                    ABS_SH + " -c 'cp \"" + srcDex + "\" \"" + dstDex + "\" && chmod 644 \"" + dstDex + "\"'");
                if (cpDex == null || !cpDex.isSuccess()) {
                    if (logger != null) logger.w("injectProcessViaRoot: dex copy failed for "
                        + m.packageName + ": " + (cpDex != null ? cpDex.getStderrString() : "null"));
                    continue;
                }
                // Copy JSON then patch cachedDexPath to point at the world-accessible dex
                shizukuHelper.executeCommand(ABS_SH + " -c 'cp \"" + srcJson + "\" \"" + dstJson + "\" && chmod 644 \"" + dstJson + "\"'");
            }

            // Patch cachedDexPath in the target JSON to the world-accessible dex path
            String sedCmd = "sed -i 's|\"cachedDexPath\":\"[^\"]*\"|\"cachedDexPath\":\"" + dstDex + "\"|g' \"" + dstJson + "\"";
            ShellUtils.CommandResult sr = shizukuHelper.executeCommand(
                ABS_SH + " -c '" + sedCmd.replace("'", "'\\''" ) + "'");
            if (logger != null) {
                if (sr != null && sr.isSuccess()) {
                    logger.i("injectProcessViaRoot: staged dex+json for " + m.packageName + " → " + dstDex);
                } else {
                    logger.w("injectProcessViaRoot: json patch failed for " + m.packageName
                        + (sr != null ? ": " + sr.getStderrString() : ""));
                }
            }
        }

        if (logger != null) logger.i("injectProcessViaRoot: injecting " + packageName
            + " (pid=" + pid + ", uid=" + uid + ") via ptrace root path");

        final RootInjector.CommandRunner runner = buildRootRunner();
        launchExecutor.execute(() -> {
            try {
                RootInjector.Result r = RootInjector.inject(
                    ShizuPosedService.this, runner, pid, soPath, "xposed_init");
                if (r.success) {
                    if (logger != null) logger.i("injectProcessViaRoot: SUCCESS for " + packageName + " (pid=" + pid + ")");
                    HookedProcess hp = new HookedProcess();
                    hp.setProcessName(packageName); hp.setPid(pid); hp.setUid(uid);
                    hp.setHooked(true); hp.setHookedAt(System.currentTimeMillis());
                    if (processMonitor != null) processMonitor.addHookedProcess(hp);
                } else if (r.exitCode == 2) {
                    if (logger != null) logger.w("injectProcessViaRoot: dlopen NULL for " + packageName
                        + " — SELinux blocked cross-domain load. Output: " + r.output);
                } else {
                    if (logger != null) logger.e("injectProcessViaRoot: FAILED for " + packageName
                        + " exit=" + r.exitCode + " output=" + r.output);
                }
            } catch (Throwable t) {
                if (logger != null) logger.e("injectProcessViaRoot threw for " + packageName + ": " + t.getMessage());
            }
        });
    }

    private boolean isPackageScoped(String packageName) {
        if (packageName == null) return false;
        try {
            List<ModuleInfo> enabled = ModuleLoader.getInstance(this).getEnabledModules();
            if (enabled == null || enabled.isEmpty()) return false;
            for (ModuleInfo m : enabled) { if (m == null || !m.enabled) continue; if (m.isAppHooked(packageName)) return true; }
        } catch (Throwable t) { if (logger != null) logger.d("isPackageScoped(" + packageName + ") failed: " + t.getMessage()); }
        return false;
    }

    private boolean isPackageAlreadyHooked(String packageName) {
        if (packageName == null) return false;
        try { Map<String, String> mirror = MarkerCache.read(this); if (mirror != null && mirror.containsKey(packageName)) return true; }
        catch (Throwable t) { if (logger != null) logger.d("isPackageAlreadyHooked: mirror read failed: " + t.getMessage()); }
        try {
            String base = resolveShellBaseDir();
            String marker = shellPath(base, SUB_DIR_HOOKED) + "/" + packageName + ".json";
            String check = "test -s \"" + marker + "\" && echo YES || echo NO";
            ShellUtils.CommandResult r = shizukuHelper.executeCommand(ABS_SH + " -c '" + check.replace("'", "'\\''" ) + "'");
            return r != null && r.isSuccess() && r.getStdoutString() != null && r.getStdoutString().contains("YES");
        } catch (Throwable t) { if (logger != null) logger.d("isPackageAlreadyHooked(" + packageName + ") shell check failed: " + t.getMessage()); return false; }
    }

    private String getStatusAuthority() {
        try {
            android.content.pm.PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), android.content.pm.PackageManager.GET_PROVIDERS);
            if (info.providers != null) {
                for (android.content.pm.ProviderInfo pi : info.providers) {
                    if (pi.name != null && pi.name.endsWith("ModuleStatusProvider")) return pi.authority;
                }
            }
        } catch (Throwable t) { if (logger != null) logger.d("getStatusAuthority PackageManager lookup failed: " + t.getMessage()); }
        String pkg = getPackageName();
        if (pkg != null && !pkg.isEmpty()) return pkg + ".status";
        return "com.shizuposed.manager.status";
    }

    // ═════════════════════════════════════════════════════════════════
    // ACCESSORS
    // ═════════════════════════════════════════════════════════════════

    public boolean isRunning() { return isRunning.get(); }
    public boolean isXposedHookStarted() { return xposedHookStarted.get(); }
    public boolean isDexDeployed() { return dexDeployed.get(); }
    public boolean isLibsDeployed() { return libsDeployed.get(); }
    public static boolean isServiceRunning() { return isServiceRunning; }
}
