package com.shizuposed.manager.core;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;

/**
 * RootInjector
 *
 * Stages the native root_inject binary (bundled as an asset) into the
 * app's private data directory and invokes it via a Shizuku command
 * runner (not via Runtime.exec("su")).
 *
 * Background: ShizuPosedService runs as uid=2000 (Shizuku shell context).
 * "su" is not on the PATH in that context.  The fix is to route the
 * root_inject invocation through ShizukuHelper.executeCommand(), which
 * already has a privileged channel to uid=0.  The caller supplies a
 * CommandRunner so this class stays dependency-free.
 *
 * The binary performs aarch64 ptrace-based SO injection:
 *   PTRACE_ATTACH -> remote mmap -> write path -> find dlopen in linker64
 *   -> call dlopen -> find entry sym -> call entry -> restore -> PTRACE_DETACH
 *
 * Exit codes from root_inject:
 *   0 = success
 *   1 = ptrace/setup error
 *   2 = dlopen returned NULL (SELinux denied cross-domain load)
 *
 * THREADING: inject() blocks until root_inject exits.  Always call it
 * from a background thread (the caller uses an ExecutorService).
 *
 * STAGING DIRECTORY: /data/data/<pkg>/files/.ri_cache/
 *   App's own private storage.  Binary is chmod 755 before execution.
 *
 * SELinux note: exit code 2 means the cross-domain dlopen was blocked.
 */
public final class RootInjector {

    private static final String TAG = "RootInjector";

    /** Asset name — built by the NDK build in native/root_inject.c */
    private static final String ASSET_NAME = "root_inject";

    /** Private staging dir inside the app's data dir */
    private static final String CACHE_SUBDIR = ".ri_cache";

    // ─────────────────────────────────────────────────────────────────

    /**
     * Abstraction over "run a shell command as root".
     *
     * The implementation supplied by ShizuPosedService wraps
     * ShizukuHelper.executeCommand(), which already holds a uid=0 binder
     * channel and does not need "su" to be on PATH.
     */
    public interface CommandRunner {
        /**
         * @param cmd  shell command to run
         * @return     CommandResult with stdout, stderr, and exit code
         */
        Result run(String cmd);

        /** Thin result type so this interface stays self-contained. */
        final class Result {
            public final boolean success;
            public final String stdout;
            public final String stderr;
            public final int exitCode;

            public Result(boolean success, String stdout, String stderr, int exitCode) {
                this.success  = success;
                this.stdout   = stdout == null ? "" : stdout;
                this.stderr   = stderr == null ? "" : stderr;
                this.exitCode = exitCode;
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────

    /** Result returned by inject(). */
    public static final class Result {
        public final boolean success;
        /** Combined stdout+stderr from root_inject */
        public final String output;
        /** Raw exit code from root_inject (0/1/2) */
        public final int exitCode;

        public Result(boolean success, String output, int exitCode) {
            this.success  = success;
            this.output   = output;
            this.exitCode = exitCode;
        }

        @Override
        public String toString() {
            return "RootInjector.Result{success=" + success
                + ", exit=" + exitCode
                + ", output=" + output + "}";
        }
    }

    private RootInjector() {}

    // ─────────────────────────────────────────────────────────────────

    /**
     * Stage the binary and inject the given SO into the target process.
     *
     * @param context  any Context (used for getFilesDir / getAssets)
     * @param runner   command runner backed by Shizuku (uid=0 channel)
     * @param pid      target process PID
     * @param soPath   absolute path to the SO on /data
     * @param entrySym symbol to call after dlopen, e.g. "xposed_init"
     * @return         Result with success flag, exit code, and output
     */
    public static Result inject(Context context,
                                CommandRunner runner,
                                int pid,
                                String soPath,
                                String entrySym) {
        try {
            String binaryPath = stageBinary(context, runner);
            if (binaryPath == null) {
                return new Result(false, "Failed to stage root_inject binary", 1);
            }

            String sym = (entrySym == null || entrySym.isEmpty())
                ? "xposed_init" : entrySym;

            // The command is run via Shizuku (uid=0), so no "su" wrapper.
            // Double-quote soPath defensively.
            String cmd = binaryPath + " " + pid
                + " \"" + soPath.replace("\"", "\\\"") + "\""
                + " " + sym;

            Log.d(TAG, "invoking root_inject via Shizuku: " + cmd);

            CommandRunner.Result r = runner.run(cmd);

            String out = r.stdout
                + (r.stderr.isEmpty() ? "" : "\n[err] " + r.stderr);

            if (r.success && r.exitCode == 0) {
                Log.i(TAG, "injection succeeded for pid " + pid);
                return new Result(true, out, 0);
            } else if (r.exitCode == 2) {
                Log.w(TAG, "dlopen returned NULL for pid " + pid
                    + " — SELinux may have blocked cross-domain load");
                return new Result(false, out, 2);
            } else {
                Log.e(TAG, "root_inject exited " + r.exitCode + " for pid " + pid
                    + " out=" + out);
                return new Result(false, out, r.exitCode);
            }

        } catch (Exception e) {
            Log.e(TAG, "inject() threw: " + e.getMessage(), e);
            return new Result(false, e.getMessage(), -1);
        }
    }

    // ─────────────────────────────────────────────────────────────────

    /**
     * Copy root_inject from assets into app-private storage and make it
     * executable.  Uses the Shizuku runner to chmod so the permission
     * sticks regardless of which UID owns the directory.
     *
     * Re-stages only when the file is absent or the asset size changed.
     *
     * @return absolute path to the staged binary, or null on failure
     */
    private static String stageBinary(Context context,
                                      CommandRunner runner) throws IOException {
        File cacheDir = new File(context.getFilesDir(), CACHE_SUBDIR);
        if (!cacheDir.exists() && !cacheDir.mkdirs()) {
            Log.e(TAG, "cannot create staging dir: " + cacheDir);
            return null;
        }

        File binary = new File(cacheDir, ASSET_NAME);

        long assetSize;
        try (InputStream in = context.getAssets().open(ASSET_NAME)) {
            assetSize = countBytes(in);
        } catch (IOException e) {
            Log.e(TAG, "asset not found: " + ASSET_NAME
                + " — did the NDK build run?");
            return null;
        }

        /* Re-stage when absent, size changed, or APK is newer than cached binary.
         * Size alone misses same-size rebuilds (e.g. code change lands in padding). */
        long apkMtime = 0L;
        try {
            apkMtime = context.getPackageManager()
                .getPackageInfo(context.getPackageName(), 0)
                .lastUpdateTime;
        } catch (Exception ignored) {}
        boolean needsWrite = !binary.exists()
                || binary.length() != assetSize
                || (apkMtime > 0 && binary.lastModified() < apkMtime);

        if (needsWrite) {
            try (InputStream in = context.getAssets().open(ASSET_NAME);
                 FileOutputStream out = new FileOutputStream(binary)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
            }
            Log.d(TAG, "staged root_inject to " + binary.getAbsolutePath());
        }

        // chmod via Shizuku (uid=0) so the execute bit sticks.
        // The binary lives in the app's own private data dir so the
        // app-process can read it; root needs to execute it.
        String path = binary.getAbsolutePath();
        runner.run("chmod 755 " + path);

        // Verify
        CommandRunner.Result check = runner.run(
            "test -x \"" + path + "\" && echo OK");
        if (check == null || !check.stdout.contains("OK")) {
            Log.w(TAG, "root_inject not executable after chmod at " + path);
            // Not fatal — root can still exec a non-exec file via /proc/self/fd;
            // but log it clearly so we can see it.
        }

        return path;
    }

    /** Drain an InputStream and return its byte count. */
    private static long countBytes(InputStream in) throws IOException {
        byte[] buf = new byte[8192];
        long total = 0;
        int n;
        while ((n = in.read(buf)) != -1) total += n;
        return total;
    }
}
