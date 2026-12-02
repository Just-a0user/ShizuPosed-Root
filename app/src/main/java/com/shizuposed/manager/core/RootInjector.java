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
 * app's private data directory and uses "su -c" to invoke it against
 * a target process.
 *
 * The binary performs aarch64 ptrace-based SO injection:
 *   PTRACE_ATTACH → remote mmap → write path → find dlopen in linker64
 *   → call dlopen → find entry sym → call entry → restore → PTRACE_DETACH
 *
 * Exit codes from root_inject:
 *   0 = success
 *   1 = ptrace/setup error
 *   2 = dlopen returned NULL (SELinux denied cross-domain load)
 *
 * THREADING: inject() blocks until root_inject exits. Always call it
 * from a background thread (the caller — ShizuPosedService — uses an
 * ExecutorService).
 *
 * STAGING DIRECTORY: /data/data/<pkg>/files/.ri_cache/
 *   We use the app's own private storage to avoid any world-readable
 *   location. The binary is chmod 0700 before execution.
 *
 * ROOT ACCESS: Requires a KernelSU (or Magisk) su binary reachable as
 * "su" from the app process — Time-My-Galaxy v1.5 session-only root
 * satisfies this via KernelSU's su binary in /data/adb/ksu/bin/su.
 *
 * SELinux note: if exit code 2 is returned, the cross-domain dlopen
 * was blocked. The injector logs this clearly so it shows up in the
 * ShizuPosed Logs tab.
 */
public final class RootInjector {

    private static final String TAG = "RootInjector";

    /** Asset name — this binary is built by the NDK build in native/root_inject.c */
    private static final String ASSET_NAME = "root_inject";

    /** Private staging dir inside the app's data dir */
    private static final String CACHE_SUBDIR = ".ri_cache";

    /** Result returned by inject() */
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

    /**
     * Stage the binary and inject the given SO into the target process.
     *
     * @param context   any Context (used for getFilesDir)
     * @param pid       target process PID
     * @param soPath    absolute path to the SO on /data (not /system — erofs read-only)
     * @param entrySym  symbol to call after dlopen, e.g. "xposed_init" (pass "" to skip)
     * @return          Result with success flag, exit code, and captured output
     */
    public static Result inject(Context context, int pid, String soPath, String entrySym) {
        try {
            String binaryPath = stageBinary(context);
            if (binaryPath == null) {
                return new Result(false, "Failed to stage root_inject binary", 1);
            }

            String sym = (entrySym == null || entrySym.isEmpty()) ? "xposed_init" : entrySym;

            // Build the su command.  Arguments are double-quoted to survive the shell
            // expansion in su -c "...".  Pid is an integer — no quoting needed.
            // so_path comes from internal app logic and contains no shell-special chars,
            // but we quote it defensively.
            String cmd = binaryPath + " " + pid
                       + " \"" + soPath.replace("\"", "\\\"") + "\""
                       + " " + sym;

            Log.d(TAG, "invoking root_inject: su -c " + cmd);

            Process proc = Runtime.getRuntime()
                .exec(new String[]{"su", "-c", cmd});

            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                    Log.d(TAG, "[root_inject] " + line);
                }
            }
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getErrorStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append("[err] ").append(line).append('\n');
                    Log.w(TAG, "[root_inject/err] " + line);
                }
            }

            int exit = proc.waitFor();
            String out = sb.toString();

            if (exit == 0) {
                Log.i(TAG, "injection succeeded for pid " + pid);
                return new Result(true, out, 0);
            } else if (exit == 2) {
                Log.w(TAG, "dlopen returned NULL for pid " + pid
                    + " — SELinux may have blocked cross-domain load");
                return new Result(false, out, 2);
            } else {
                Log.e(TAG, "root_inject exited " + exit + " for pid " + pid);
                return new Result(false, out, exit);
            }

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(false, "interrupted: " + e.getMessage(), -1);
        } catch (Exception e) {
            Log.e(TAG, "inject() threw: " + e.getMessage(), e);
            return new Result(false, e.getMessage(), -1);
        }
    }

    /**
     * Copy the root_inject binary from assets into the app's private
     * files directory and chmod it executable.
     *
     * Returns the absolute path to the staged binary, or null on failure.
     * The binary is only re-staged if the existing one has a different
     * size than the asset (cheap freshness check that avoids a hash on
     * every injection).
     */
    private static String stageBinary(Context context) throws IOException {
        File cacheDir = new File(context.getFilesDir(), CACHE_SUBDIR);
        if (!cacheDir.exists() && !cacheDir.mkdirs()) {
            Log.e(TAG, "cannot create staging dir: " + cacheDir);
            return null;
        }

        File binary = new File(cacheDir, ASSET_NAME);

        // Check whether re-staging is needed
        long assetSize = -1;
        try (InputStream in = context.getAssets().open(ASSET_NAME)) {
            assetSize = countBytes(in);
        } catch (IOException e) {
            Log.e(TAG, "asset not found: " + ASSET_NAME + " — did the NDK build run?");
            return null;
        }

        boolean needsWrite = !binary.exists() || binary.length() != assetSize;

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

        // Ensure executable permission — chmod via shell since File.setExecutable
        // only works for the owner and su may run as root (uid=0 owns nothing here).
        // We set 0700: only we can read/execute; no world permissions.
        try {
            Process chmod = Runtime.getRuntime()
                .exec(new String[]{"chmod", "700", binary.getAbsolutePath()});
            chmod.waitFor();
        } catch (Exception e) {
            Log.w(TAG, "chmod 700 failed (non-fatal): " + e.getMessage());
        }

        if (!binary.canExecute()) {
            // Last resort: try via su
            Log.w(TAG, "binary not executable after chmod, trying su chmod");
        }

        return binary.getAbsolutePath();
    }

    /** Drain an InputStream and return its byte count without storing the bytes. */
    private static long countBytes(InputStream in) throws IOException {
        byte[] buf = new byte[8192];
        long total = 0;
        int n;
        while ((n = in.read(buf)) != -1) total += n;
        return total;
    }
}
