package com.shizuposed.manager.ui;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.cardview.widget.CardView;
import androidx.fragment.app.Fragment;

import com.shizuposed.manager.R;
import com.shizuposed.manager.ShizuPosedManagerApp;
import com.shizuposed.manager.core.ModuleLoader;
import com.shizuposed.manager.core.ProcessMonitor;
import com.shizuposed.manager.model.ModuleInfo;
import com.shizuposed.manager.runtime.RuntimePrefs;
import com.shizuposed.manager.service.ShizuPosedService;
import com.shizuposed.manager.utils.Logger;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import de.robv.android.xposed.LSPosedManager;
import de.robv.android.xposed.XposedBridge;

/**
 * HomeFragment
 *
 * The Home tab. Shows:
 *   • A status card ("Activated" / "Not Activated") at the top,
 *     with a check or cross icon matching the state.
 *   • A row of counters: scoped apps, active modules, installed apps.
 *   • A Framework Info card with the same fields LSPosed's Home
 *     tab reports.
 *   • A refresh button.
 *
 * STATUS SEMANTICS
 * ----------------
 * "Activated" means ShizuPosed is fully operational: Shizuku is
 * authorized and the foreground service is running. Anything else
 * is "Not Activated" with a short subtitle explaining what's
 * missing.
 *
 * Two icons live in the status card:
 *   • ivStatusIcon     — the green check, visible when Activated
 *   • ivStatusIconCross — the red cross, visible when Not Activated
 *
 * updateStatus() swaps them. Only one is ever visible.
 */
public class HomeFragment extends Fragment {

    private TextView tvStatus, tvStatusDetail;
    private TextView tvHookedCount, tvTotalApps, tvActiveModules;
    private CardView cardStatus;
    private ImageView ivStatusIcon, ivStatusIconCross;
    private Button btnRefresh, btnStartService;

    // Framework info card fields
    private TextView tvFrameworkVersion, tvApiVersion;
    private TextView tvShellPackage, tvShellUid;
    private TextView tvSystemVersion, tvDevice, tvSystemAbi;
    private TextView tvFrameworkApiProtection, tvFrameworkDexOptimize;

    // Root status card fields
    private ImageView ivRootDot, ivRootExpand;
    private TextView tvRootStatusSub;
    private CheckBox cbRootConfirmed;
    private LinearLayout layoutRootDetails, rowRootHeader;
    private TextView tvRootUid, tvRootMethod, tvRootCapPtrace, tvRootCapModule;
    private TextView tvRootSelinux, tvRootInjectBin;
    private boolean rootDetailsExpanded = false;
    private final ExecutorService rootProbeExecutor = Executors.newSingleThreadExecutor();

    private Logger logger;
    private ProcessMonitor processMonitor;
    private ModuleLoader moduleLoader;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private volatile boolean viewReady = false;

    private static final String SHELL_PACKAGE = "com.android.shell";
    private static final int SHELL_UID = 2000;

    private final Runnable statusUpdater = new Runnable() {
        @Override
        public void run() {
            updateRealData();
            mainHandler.postDelayed(this, 3000);
        }
    };

    // ═════════════════════════════════════════════════════════════
    // LIFECYCLE
    // ═════════════════════════════════════════════════════════════

    @Override
    public void onAttach(@NonNull Context context) {
        super.onAttach(context);
        logger = Logger.getInstance(context);
        processMonitor = ProcessMonitor.getInstance(context);
        moduleLoader = ModuleLoader.getInstance(context);
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater,
                             @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_home, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view,
                              @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        viewReady = true;
        initViews(view);
        populateFrameworkInfo();
        setupListeners();
        updateRealData();
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        viewReady = false;
        mainHandler.removeCallbacks(statusUpdater);

        tvStatus = null;
        tvStatusDetail = null;
        tvHookedCount = null;
        tvTotalApps = null;
        tvActiveModules = null;
        cardStatus = null;
        ivStatusIcon = null;
        ivStatusIconCross = null;
        btnRefresh = null;
        btnStartService = null;
        tvFrameworkVersion = null;
        tvApiVersion = null;
        tvShellPackage = null;
        tvShellUid = null;
        tvSystemVersion = null;
        tvDevice = null;
        tvSystemAbi = null;
        tvFrameworkApiProtection = null;
        tvFrameworkDexOptimize = null;

        ivRootDot = null;
        ivRootExpand = null;
        tvRootStatusSub = null;
        cbRootConfirmed = null;
        layoutRootDetails = null;
        rowRootHeader = null;
        tvRootUid = null;
        tvRootMethod = null;
        tvRootCapPtrace = null;
        tvRootCapModule = null;
        tvRootSelinux = null;
        tvRootInjectBin = null;
    }

    @Override
    public void onResume() {
        super.onResume();
        if (logger == null) return;
        mainHandler.post(statusUpdater);
        updateRealData();
    }

    @Override
    public void onPause() {
        super.onPause();
        mainHandler.removeCallbacks(statusUpdater);
    }

    // ═════════════════════════════════════════════════════════════
    // VIEW + EVENT WIRING
    // ═════════════════════════════════════════════════════════════

    public void refresh() {
        if (!viewReady) {
            if (logger != null) logger.d("refresh() skipped: view not ready");
            return;
        }
        updateRealData();
    }

    private void initViews(View view) {
        tvStatus = view.findViewById(R.id.tvStatus);
        tvStatusDetail = view.findViewById(R.id.tvStatusDetail);
        tvHookedCount = view.findViewById(R.id.tvHookedCount);
        tvTotalApps = view.findViewById(R.id.tvTotalApps);
        tvActiveModules = view.findViewById(R.id.tvActiveModules);
        cardStatus = view.findViewById(R.id.cardStatus);
        ivStatusIcon = view.findViewById(R.id.ivStatusIcon);
        ivStatusIconCross = view.findViewById(R.id.ivStatusIconCross);
        btnRefresh = view.findViewById(R.id.btnRefresh);
        btnStartService = view.findViewById(R.id.btnStartService);

        tvFrameworkVersion = view.findViewById(R.id.tvFrameworkVersion);
        tvApiVersion = view.findViewById(R.id.tvApiVersion);
        tvShellPackage = view.findViewById(R.id.tvShellPackage);
        tvShellUid = view.findViewById(R.id.tvShellUid);
        tvSystemVersion = view.findViewById(R.id.tvSystemVersion);
        tvDevice = view.findViewById(R.id.tvDevice);
        tvSystemAbi = view.findViewById(R.id.tvSystemAbi);
        tvFrameworkApiProtection = view.findViewById(R.id.tvFrameworkApiProtection);
        tvFrameworkDexOptimize = view.findViewById(R.id.tvFrameworkDexOptimize);

        ivRootDot = view.findViewById(R.id.ivRootDot);
        ivRootExpand = view.findViewById(R.id.ivRootExpand);
        tvRootStatusSub = view.findViewById(R.id.tvRootStatusSub);
        cbRootConfirmed = view.findViewById(R.id.cbRootConfirmed);
        layoutRootDetails = view.findViewById(R.id.layoutRootDetails);
        rowRootHeader = view.findViewById(R.id.rowRootHeader);
        tvRootUid = view.findViewById(R.id.tvRootUid);
        tvRootMethod = view.findViewById(R.id.tvRootMethod);
        tvRootCapPtrace = view.findViewById(R.id.tvRootCapPtrace);
        tvRootCapModule = view.findViewById(R.id.tvRootCapModule);
        tvRootSelinux = view.findViewById(R.id.tvRootSelinux);
        tvRootInjectBin = view.findViewById(R.id.tvRootInjectBin);
    }

    private void setupListeners() {
        if (btnRefresh != null) {
            btnRefresh.setOnClickListener(v -> updateRealData());
        }
        if (btnStartService != null) {
            btnStartService.setOnClickListener(v -> startService());
        }
        setupRootCard();
    }

    private void setupRootCard() {
        if (cbRootConfirmed == null || rowRootHeader == null) return;
        Context ctx = requireContext();

        // Restore saved checkbox state
        boolean confirmed = RuntimePrefs.isRootConfirmedByUser(ctx);
        cbRootConfirmed.setChecked(confirmed);
        updateRootDot(confirmed, false); // don't probe yet — wait for async

        // Checkbox toggle — save, unlock features, and re-probe for status display
        cbRootConfirmed.setOnCheckedChangeListener((btn, checked) -> {
            RuntimePrefs.setRootConfirmedByUser(ctx, checked);
            RuntimePrefs.setRootInjectionEnabled(ctx, checked); // unlock root features immediately
            if (checked) {
                if (tvRootStatusSub != null) tvRootStatusSub.setText("Root features unlocked — probing…");
                probeRootAsync();
            } else {
                updateRootDot(false, false);
                if (tvRootStatusSub != null) tvRootStatusSub.setText("Tap to confirm");
            }
        });

        // Header row tap — toggle details expand
        rowRootHeader.setOnClickListener(v -> {
            if (layoutRootDetails == null || ivRootExpand == null) return;
            rootDetailsExpanded = !rootDetailsExpanded;
            layoutRootDetails.setVisibility(
                rootDetailsExpanded ? View.VISIBLE : View.GONE);
            ivRootExpand.setImageResource(
                rootDetailsExpanded ? R.drawable.ic_expand_less : R.drawable.ic_expand_more);
            if (rootDetailsExpanded && cbRootConfirmed != null
                    && cbRootConfirmed.isChecked()) {
                probeRootAsync();
            }
        });

        // If already confirmed, kick off a probe on load
        if (confirmed) probeRootAsync();
    }

    /** Probe root capability on a background thread, update UI on main. */
    private void probeRootAsync() {
        if (!viewReady) return;
        rootProbeExecutor.execute(() -> {
            RootProbeResult r = probeRoot();
            mainHandler.post(() -> {
                if (!viewReady) return;
                applyRootProbeResult(r);
            });
        });
    }

    private static final class RootProbeResult {
        boolean rootAvailable;
        String uid;
        String method;
        String capPtrace;
        String capModule;
        String selinux;
        String injectBin;
    }

    /** Resolve the absolute su binary path, trying KernelSU first. */
    private static String resolveSuBinaryForProbe() {
        final String[] CANDIDATES = {
            "/data/adb/ksu/bin/su",
            "/data/adb/magisk/su",
            "/system/xbin/su",
            "/system/bin/su",
        };
        for (String path : CANDIDATES) {
            if (new File(path).canExecute()) return path;
        }
        return "su"; // fallback — will likely fail in Shizuku context
    }

    private RootProbeResult probeRoot() {
        RootProbeResult r = new RootProbeResult();
        try {
            // Try running 'id' as root via su — use absolute path so this works
            // when invoked from Shizuku context (uid=2000, 'su' not on PATH).
            String suBin = resolveSuBinaryForProbe();
            Process p = Runtime.getRuntime().exec(
                new String[]{suBin, "-c", "id && cat /proc/self/status | grep CapEff && cat /proc/self/attr/current 2>/dev/null"});
            p.waitFor();
            BufferedReader br = new BufferedReader(
                new java.io.InputStreamReader(p.getInputStream()));
            StringBuilder out = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) out.append(line).append("\n");
            br.close();
            String output = out.toString();

            if (output.contains("uid=0")) {
                r.rootAvailable = true;
                r.uid = "0 (root)";

                // Detect method
                if (output.contains("ksu") || output.contains("KernelSU")) {
                    r.method = "KernelSU";
                } else if (output.contains("magisk")) {
                    r.method = "Magisk";
                } else {
                    r.method = "Unknown su";
                }

                // Parse CapEff hex
                String capEffHex = "";
                for (String l : output.split("\n")) {
                    if (l.startsWith("CapEff:")) {
                        capEffHex = l.replace("CapEff:", "").trim();
                        break;
                    }
                }
                if (!capEffHex.isEmpty()) {
                    try {
                        long caps = Long.parseUnsignedLong(capEffHex, 16);
                        // CAP_SYS_PTRACE = bit 19, CAP_SYS_MODULE = bit 16
                        r.capPtrace = ((caps >> 19) & 1) == 1 ? "✓ Present" : "✗ Missing";
                        r.capModule = ((caps >> 16) & 1) == 1 ? "✓ Present" : "✗ Missing";
                    } catch (NumberFormatException e) {
                        r.capPtrace = "Parse error";
                        r.capModule = "Parse error";
                    }
                } else {
                    r.capPtrace = "—";
                    r.capModule = "—";
                }

                // SELinux context (last non-empty line)
                r.selinux = "—";
                for (String l : output.split("\n")) {
                    if (l.startsWith("u:r:")) r.selinux = l.trim();
                }
            } else {
                r.rootAvailable = false;
                r.uid = "not root";
                r.method = "su failed";
                r.capPtrace = "—";
                r.capModule = "—";
                r.selinux = "—";
            }
        } catch (Exception e) {
            r.rootAvailable = false;
            r.uid = "probe failed";
            r.method = e.getMessage() != null ? e.getMessage() : "exception";
            r.capPtrace = "—";
            r.capModule = "—";
            r.selinux = "—";
        }

        // Check root_inject binary — RootInjector stages it to .ri_cache/root_inject
        try {
            File bin = new File(requireContext().getFilesDir(), ".ri_cache/root_inject");
            if (bin.exists()) {
                r.injectBin = "Found (" + bin.getAbsolutePath() + ")"
                    + (bin.canExecute() ? " +x" : " no-exec");
            } else {
                r.injectBin = "Not extracted";
            }
        } catch (Exception e) {
            r.injectBin = "—";
        }

        return r;
    }

    private void applyRootProbeResult(RootProbeResult r) {
        if (!viewReady) return;
        boolean confirmed = cbRootConfirmed != null && cbRootConfirmed.isChecked();
        updateRootDot(confirmed && r.rootAvailable, r.rootAvailable || !confirmed);

        if (tvRootStatusSub != null) {
            if (!confirmed) {
                tvRootStatusSub.setText("Tap to confirm");
            } else if (r.rootAvailable) {
                tvRootStatusSub.setText("Root detected — ready for injection");
            } else {
                tvRootStatusSub.setText("Root not detected — su returned non-root");
            }
        }

        if (tvRootUid != null) tvRootUid.setText(r.uid != null ? r.uid : "—");
        if (tvRootMethod != null) tvRootMethod.setText(r.method != null ? r.method : "—");
        if (tvRootCapPtrace != null) {
            tvRootCapPtrace.setText(r.capPtrace != null ? r.capPtrace : "—");
            if (r.capPtrace != null) {
                tvRootCapPtrace.setTextColor(requireContext().getColor(
                    r.capPtrace.startsWith("✓")
                        ? android.R.color.holo_green_light
                        : android.R.color.holo_red_light));
            }
        }
        if (tvRootCapModule != null) {
            tvRootCapModule.setText(r.capModule != null ? r.capModule : "—");
            if (r.capModule != null) {
                tvRootCapModule.setTextColor(requireContext().getColor(
                    r.capModule.startsWith("✓")
                        ? android.R.color.holo_green_light
                        : android.R.color.holo_red_light));
            }
        }
        if (tvRootSelinux != null) tvRootSelinux.setText(r.selinux != null ? r.selinux : "—");
        if (tvRootInjectBin != null) tvRootInjectBin.setText(r.injectBin != null ? r.injectBin : "—");
    }

    private void updateRootDot(boolean green, boolean checked) {
        if (ivRootDot == null) return;
        int drawable;
        if (!checked) {
            drawable = R.drawable.dot_grey;
        } else if (green) {
            drawable = R.drawable.dot_green;
        } else {
            drawable = R.drawable.dot_red;
        }
        ivRootDot.setImageResource(drawable);
    }

    // ═════════════════════════════════════════════════════════════
    // FRAMEWORK INFO
    // ═════════════════════════════════════════════════════════════

    private void populateFrameworkInfo() {
        if (!viewReady) return;
        if (tvFrameworkVersion == null) return;

        String frameworkVersion;
        try {
            frameworkVersion = LSPosedManager.getFrameworkName()
                + " " + LSPosedManager.getVersionName();
        } catch (Throwable t) {
            frameworkVersion = "ShizuPosed";
        }
        tvFrameworkVersion.setText(frameworkVersion);
        tvApiVersion.setText(String.valueOf(XposedBridge.getXposedVersion()));
        tvShellPackage.setText(SHELL_PACKAGE);
        tvShellUid.setText(String.valueOf(SHELL_UID));

        String systemVersion = "Android " + Build.VERSION.RELEASE
            + " (API " + Build.VERSION.SDK_INT + ")";
        tvSystemVersion.setText(systemVersion);

        String manufacturer = Build.MANUFACTURER != null
            ? capitalize(Build.MANUFACTURER) : "";
        String model = Build.MODEL != null ? Build.MODEL : "";
        String device = (manufacturer + " " + model).trim();
        if (device.isEmpty()) device = "Unknown";
        tvDevice.setText(device);

        String abi = "unknown";
        try {
            String[] abis = Build.SUPPORTED_ABIS;
            if (abis != null && abis.length > 0) abi = abis[0];
        } catch (Throwable ignored) {}
        tvSystemAbi.setText(abi);

        populateXStealthStatus();

        if (logger != null) {
            logger.d("Framework info: " + frameworkVersion
                + ", API " + XposedBridge.getXposedVersion()
                + ", shell " + SHELL_PACKAGE + " (uid " + SHELL_UID + ")"
                + ", " + systemVersion
                + ", " + device
                + ", ABI " + abi);
        }
    }

    private void populateXStealthStatus() {
        if (!viewReady) return;
        Context ctx = requireContext();

        if (tvFrameworkApiProtection != null) {
            boolean master = com.shizuposed.manager.stealth.XStealthPrefs
                .isEnabled(ctx);
            boolean on = master && com.shizuposed.manager.stealth.XStealthPrefs
                .isApiProtectionEnabled(ctx);

            String label;
            int colorRes;
            if (!master) {
                label = "Inactive";
                colorRes = android.R.color.darker_gray;
            } else if (on) {
                label = "Active";
                colorRes = android.R.color.holo_green_light;
            } else {
                label = "Disabled";
                colorRes = android.R.color.darker_gray;
            }
            tvFrameworkApiProtection.setText(label);
            tvFrameworkApiProtection.setTextColor(ctx.getColor(colorRes));
        }

        if (tvFrameworkDexOptimize != null) {
            boolean on = com.shizuposed.manager.stealth.XStealthPrefs
                .isDexOptimizeEnabled(ctx);
            tvFrameworkDexOptimize.setText(on ? "Enabled" : "Disabled");
            tvFrameworkDexOptimize.setTextColor(ctx.getColor(
                on ? android.R.color.holo_green_light
                   : android.R.color.darker_gray));
        }
    }

    private static String capitalize(String s) {
        if (s == null || s.isEmpty()) return s;
        StringBuilder out = new StringBuilder(s.length());
        boolean upperNext = true;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || c == '_' || c == '-') {
                out.append(c);
                upperNext = true;
            } else if (upperNext) {
                out.append(Character.toUpperCase(c));
                upperNext = false;
            } else {
                out.append(Character.toLowerCase(c));
            }
        }
        return out.toString();
    }

    // ═════════════════════════════════════════════════════════════
    // STATUS + COUNTERS
    // ═════════════════════════════════════════════════════════════

    private void updateRealData() {
        if (!viewReady) return;
        if (logger == null || moduleLoader == null) return;

        ShizuPosedManagerApp app = ShizuPosedManagerApp.getInstance();
        boolean shizukuAuthorized = app != null && app.isShizukuAuthorized();
        boolean serviceRunning =
            ShizuPosedService.isServiceRunning()
            || (app != null && app.isServiceAutoStarted());

        updateStatus(shizukuAuthorized, serviceRunning);

        if (tvTotalApps != null) {
            tvTotalApps.setText(String.valueOf(getTotalInstalledApps()));
        }
        if (tvHookedCount != null) {
            tvHookedCount.setText(String.valueOf(getScopedAppCount()));
        }
        if (tvActiveModules != null) {
            tvActiveModules.setText(String.valueOf(getEnabledModuleCount()));
        }

        populateXStealthStatus();

        if (logger != null) {
            logger.d("Updated real data - Scoped: " + getScopedAppCount()
                + ", Active modules: " + getEnabledModuleCount()
                + ", Apps: " + getTotalInstalledApps()
                + ", Service: " + serviceRunning
                + ", Shizuku: " + shizukuAuthorized);
        }
    }

    /**
     * Binary status with a matching icon.
     *
     *   Activated      → green check
     *   Not Activated  → red cross
     *
     * The subtitle tells the user exactly what's missing. The
     * "Activate" button is shown only when the user can act on it —
     * i.e. Shizuku is authorized but the service isn't running.
     */
    private void updateStatus(boolean shizukuAuthorized, boolean serviceRunning) {
        if (tvStatus == null || cardStatus == null) return;
        if (!isAdded()) return;
        Context ctx = requireContext();

        boolean activated = shizukuAuthorized && serviceRunning;

        // ── Icon swap. Only one is ever visible.
        if (ivStatusIcon != null) {
            ivStatusIcon.setVisibility(activated ? View.VISIBLE : View.GONE);
        }
        if (ivStatusIconCross != null) {
            ivStatusIconCross.setVisibility(activated ? View.GONE : View.VISIBLE);
        }

        if (!shizukuAuthorized) {
            tvStatus.setText("Not Activated");
            tvStatus.setTextColor(ctx.getColor(android.R.color.holo_red_light));
            if (tvStatusDetail != null) {
                tvStatusDetail.setText("Grant Shizuku permission to continue");
            }
            if (btnStartService != null) {
                btnStartService.setVisibility(View.VISIBLE);
                btnStartService.setEnabled(false);
            }
        } else if (serviceRunning) {
            tvStatus.setText("Activated");
            tvStatus.setTextColor(ctx.getColor(android.R.color.holo_green_light));
            if (tvStatusDetail != null) {
                tvStatusDetail.setText("Framework is running");
            }
            if (btnStartService != null) {
                btnStartService.setVisibility(View.GONE);
            }
        } else {
            tvStatus.setText("Not Activated");
            tvStatus.setTextColor(ctx.getColor(android.R.color.holo_orange_light));
            if (tvStatusDetail != null) {
                tvStatusDetail.setText("Tap Activate to start the service");
            }
            if (btnStartService != null) {
                btnStartService.setVisibility(View.VISIBLE);
                btnStartService.setEnabled(true);
            }
        }
    }

    private int getTotalInstalledApps() {
        try {
            PackageManager pm = requireContext().getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            return apps != null ? apps.size() : 0;
        } catch (Exception e) {
            if (logger != null) {
                logger.e("Error getting total apps: " + e.getMessage());
            }
            return 0;
        }
    }

    private int getScopedAppCount() {
        if (moduleLoader == null) return 0;
        try {
            Set<String> union = new HashSet<>();
            for (ModuleInfo m : moduleLoader.getEnabledModules()) {
                if (m.hookedApps != null) union.addAll(m.hookedApps);
            }
            return union.size();
        } catch (Throwable t) {
            if (logger != null) {
                logger.e("getScopedAppCount error: " + t.getMessage());
            }
            return 0;
        }
    }

    private int getEnabledModuleCount() {
        if (moduleLoader == null) return 0;
        try {
            return moduleLoader.getEnabledModules().size();
        } catch (Throwable t) {
            return 0;
        }
    }

    // ═════════════════════════════════════════════════════════════
    // SERVICE CONTROL
    // ═════════════════════════════════════════════════════════════

    private void startService() {
        if (!isAdded() || getContext() == null) return;
        try {
            Intent serviceIntent = new Intent(
                requireContext(), ShizuPosedService.class);
            requireContext().startForegroundService(serviceIntent);
            Toast.makeText(requireContext(), "Service starting…",
                Toast.LENGTH_SHORT).show();
            if (logger != null) logger.i("Service started manually");
            mainHandler.postDelayed(this::updateRealData, 1000);
        } catch (Exception e) {
            Toast.makeText(requireContext(), "Failed to start service",
                Toast.LENGTH_SHORT).show();
            if (logger != null) logger.e("Start service error: " + e.getMessage());
        }
    }
}