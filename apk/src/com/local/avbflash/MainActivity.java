package com.local.avbflash;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/**
 * AVB 一键 Root（PD2338）UI 壳层（纯 Android SDK 现代卡片风格，无第三方依赖）。
 *
 * 进程级单实例 {@link Session} 持有唯一的 {@link FlashEngine}、后台任务状态与日志缓冲，
 * 确保 Android 重建 Activity 时不会并发启动第二个写任务，新 Activity 自动重新附着到运行中的任务。
 */
public class MainActivity extends Activity {

    static final int COUNTDOWN_SEC = 10;
    private static final int REQ_IMPORT_KEY = 3001;

    // 配色系统（浅色卡片 + 深色终端日志）
    private static final int C_BG = 0xFFF4F6FA;
    private static final int C_CARD = 0xFFFFFFFF;
    private static final int C_CARD_DISABLED = 0xFFF8FAFC;
    private static final int C_BORDER = 0xFFE2E8F0;
    private static final int C_TEXT_PRIMARY = 0xFF0F172A;
    private static final int C_TEXT_SECONDARY = 0xFF64748B;
    private static final int C_TEXT_MUTED = 0xFF94A3B8;

    private static final int C_ACCENT = 0xFF2563EB;
    private static final int C_ACCENT_SOFT = 0xFFDBEAFE;
    private static final int C_SUCCESS = 0xFF15803D;
    private static final int C_SUCCESS_SOFT = 0xFFDCFCE7;
    private static final int C_WARN = 0xFFB45309;
    private static final int C_WARN_SOFT = 0xFFFEF3C7;
    private static final int C_DANGER = 0xFFDC2626;
    private static final int C_DANGER_SOFT = 0xFFFEE2E2;
    private static final int C_NEUTRAL_SOFT = 0xFFE2E8F0;

    private static final int C_TERM_BG = 0xFF0F172A;
    private static final int C_TERM_HEADER = 0xFF1E293B;
    private static final int C_TERM_TEXT = 0xFFE2E8F0;
    private static final int C_TERM_OK = 0xFF4ADE80;
    private static final int C_TERM_ERR = 0xFFF87171;
    private static final int C_TERM_WARN = 0xFFFBBF24;
    private static final int C_TERM_INFO = 0xFF38BDF8;

    static final String[] STEP_TITLES = {
            "备份当前分区",
            "验收修补后的 init_boot",
            "准备签名密钥",
            "签名备份镜像并生成刷写包",
            "刷入并验证",
            "重启设备"
    };

    static final String[] STEP_SUBTITLES = {
            "导出 devinfo + 7 个链式分区，解包 init_boot_raw",
            "核对 KernelSU 修补产物并锁定私有副本",
            "生成新密钥，或从文件导入 RSA-2048 私钥",
            "离线调用原版 avbroot 重签并全链校验",
            "写入 8 个分区、回读校验 + 实机 verify-device",
            "全部校验通过后重启（首次换 key 需清 data）"
    };

    private TextView envBadgeView;
    private TextView deviceSummaryView;
    private TextView progressLabelView;
    private ProgressBar progressBar;
    private StepCard[] stepCards;
    private TextView stopBtn;
    private TextView logView;
    private ScrollView logScroll;
    private Session session;
    private volatile Gate activeDialogGate;
    private volatile AlertDialog activeDialog;

    static final class Gate {
        final CountDownLatch latch = new CountDownLatch(1);
        volatile boolean accepted = false;
    }

    private static final class StepCard {
        final LinearLayout root;
        final TextView numBadge;
        final TextView titleView;
        final TextView subtitleView;
        final TextView statusPill;

        StepCard(LinearLayout root, TextView numBadge, TextView titleView,
                 TextView subtitleView, TextView statusPill) {
            this.root = root;
            this.numBadge = numBadge;
            this.titleView = titleView;
            this.subtitleView = subtitleView;
            this.statusPill = statusPill;
        }
    }

    // ------------------------------------------------------------ 进程级任务协调器

    static final class Session implements FlashEngine.UiCallbacks {
        private static Session instance;

        final Handler ui = new Handler(Looper.getMainLooper());
        final FlashEngine engine;
        private final Object lock = new Object();
        private final List<String> logHistory = new ArrayList<String>();
        private volatile MainActivity attached;
        private boolean busy = false;
        private boolean loggedIncompleteOnce = false;

        private Session(Context appContext) {
            File privateRoot = new File(appContext.getFilesDir(), "avbroot");
            File avbrootBin = new File(appContext.getApplicationInfo().nativeLibraryDir, "libavbroot.so");
            AvbBackend avb = new AvbrootCli(avbrootBin, appContext.getCacheDir());
            this.engine = new FlashEngine(new Shell(), avb, privateRoot, appContext.getCacheDir(), this);
        }

        static synchronized Session get(Context context) {
            if (instance == null) {
                instance = new Session(context.getApplicationContext());
            }
            return instance;
        }

        void attach(MainActivity activity) {
            List<String> snapshot;
            synchronized (lock) {
                attached = activity;
                snapshot = new ArrayList<String>(logHistory);
            }
            activity.replayLogs(snapshot);
            refreshSteps();
        }

        void detach(MainActivity activity) {
            synchronized (lock) {
                if (attached == activity) {
                    attached = null;
                }
            }
        }

        String dumpLogsText() {
            synchronized (lock) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < logHistory.size(); i++) {
                    sb.append(logHistory.get(i)).append('\n');
                }
                return sb.toString();
            }
        }

        void launchImportKey(final String pemText) {
            synchronized (lock) {
                if (busy || engine.isOperationRunning()) {
                    String active = engine.activeOperationName();
                    log("正在执行" + (active.isEmpty() ? "" : "「" + active + "」") + "，请等待完成…");
                    return;
                }
                busy = true;
            }
            refreshSteps();
            engine.clearAbort();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        engine.runStepImportKey(pemText);
                    } catch (Exception e) {
                        log("✗ 异常：" + e);
                    } finally {
                        synchronized (lock) {
                            busy = false;
                        }
                        refreshSteps();
                    }
                }
            }, "avbflash-import-key").start();
        }

        void launch(final int what) {
            synchronized (lock) {
                if (busy || engine.isOperationRunning()) {
                    String active = engine.activeOperationName();
                    log("正在执行" + (active.isEmpty() ? "" : "「" + active + "」") + "，请等待完成…");
                    return;
                }
                busy = true;
            }
            refreshSteps();
            engine.clearAbort();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        switch (what) {
                            case Click.BACKUP:
                                engine.runStepBackup();
                                break;
                            case Click.CHECK_PATCH:
                                engine.runStepCheckPatch();
                                break;
                            case Click.PREPARE_KEY:
                                engine.runStepPrepareKey();
                                break;
                            case Click.BUILD_PACKAGE:
                                engine.runStepBuildSignedPackage();
                                break;
                            case Click.FLASH:
                                engine.runStepFlash();
                                break;
                            case Click.REBOOT:
                                engine.runStepReboot();
                                break;
                            default:
                                break;
                        }
                    } catch (Exception e) {
                        log("✗ 异常：" + e);
                    } finally {
                        synchronized (lock) {
                            busy = false;
                        }
                        refreshSteps();
                    }
                }
            }, "avbflash-worker").start();
        }

        void requestStop() {
            engine.requestStop();
            MainActivity a = attached;
            if (a != null) {
                a.cancelActiveDialog();
            }
        }

        void refreshSteps() {
            new Thread(new Runnable() {
                @Override
                public void run() {
                    final FlashEngine.UiState st = engine.computeUiState();
                    final boolean showIncompleteLog;
                    synchronized (lock) {
                        if (st.flashIncomplete && !loggedIncompleteOnce
                                && st.flashSummary != null && !st.flashSummary.isEmpty()) {
                            loggedIncompleteOnce = true;
                            showIncompleteLog = true;
                        } else {
                            if (!st.flashIncomplete) loggedIncompleteOnce = false;
                            showIncompleteLog = false;
                        }
                    }
                    if (showIncompleteLog) {
                        log("⚠ 检测到未完成的刷写事务，已锁定 ①~④ 与 ⑥ 重启：");
                        log(st.flashSummary);
                    }
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            MainActivity a = attached;
                            if (a != null && !a.isFinishing() && !a.isDestroyed()) {
                                a.applyUiState(st);
                            }
                        }
                    });
                }
            }, "avbflash-state").start();
        }

        @Override
        public void log(final String line) {
            synchronized (lock) {
                logHistory.add(line);
                if (logHistory.size() > 1000) {
                    logHistory.remove(0);
                }
            }
            ui.post(new Runnable() {
                @Override
                public void run() {
                    MainActivity a = attached;
                    if (a != null && !a.isFinishing() && !a.isDestroyed()) {
                        a.appendLog(line);
                    }
                }
            });
        }

        @Override
        public boolean confirmCountdown(String title, String message, String okLabel) throws Exception {
            MainActivity a = attached;
            if (a == null || a.isFinishing() || a.isDestroyed()) return false;
            return a.showCountdownDialog(title, message, okLabel);
        }

        @Override
        public void showInfo(String title, String message) {
            MainActivity a = attached;
            if (a == null || a.isFinishing() || a.isDestroyed()) return;
            a.showInfoDialog(title, message);
        }

        @Override
        public boolean confirmReboot(String title, String message) throws Exception {
            MainActivity a = attached;
            if (a == null || a.isFinishing() || a.isDestroyed()) return false;
            return a.showRebootDialog(title, message);
        }
    }

    // ------------------------------------------------------------ 生命周期

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        configureSystemBars();
        session = Session.get(this);

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(C_BG);
        page.setPadding(dp(14), dp(12), dp(14), dp(12));

        // 1) 顶部标题与状态总览卡
        page.addView(buildHeaderCard());

        // 2) 中部六步流程卡片区（小屏支持滚动）
        ScrollView stepsScroll = new ScrollView(this);
        stepsScroll.setVerticalScrollBarEnabled(false);
        LinearLayout stepsBox = new LinearLayout(this);
        stepsBox.setOrientation(LinearLayout.VERTICAL);
        stepsBox.setPadding(0, dp(8), 0, dp(4));

        stepCards = new StepCard[6];
        for (int i = 0; i < 6; i++) {
            StepCard card = buildStepCard(i);
            stepCards[i] = card;
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(8);
            stepsBox.addView(card.root, lp);
        }
        stepsScroll.addView(stepsBox);

        LinearLayout.LayoutParams stepsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1.15f);
        page.addView(stepsScroll, stepsLp);

        // 3) 底部终端风格日志面板（带复制日志 + 停止任务）
        LinearLayout terminalCard = buildTerminalCard();
        LinearLayout.LayoutParams termLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 0.85f);
        termLp.topMargin = dp(6);
        page.addView(terminalCard, termLp);

        setContentView(page);

        stepCards[0].root.setOnClickListener(new Click(session, Click.BACKUP));
        stepCards[1].root.setOnClickListener(new Click(session, Click.CHECK_PATCH));
        stepCards[2].root.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showPrepareKeyChooser();
            }
        });
        stepCards[3].root.setOnClickListener(new Click(session, Click.BUILD_PACKAGE));
        stepCards[4].root.setOnClickListener(new Click(session, Click.FLASH));
        stepCards[5].root.setOnClickListener(new Click(session, Click.REBOOT));

        applyUiState(new FlashEngine.UiState());
        session.attach(this);
    }

    @SuppressWarnings("deprecation")
    private void configureSystemBars() {
        Window w = getWindow();
        if (w != null) {
            w.setStatusBarColor(C_BG);
            w.setNavigationBarColor(C_BG);
            View decor = w.getDecorView();
            if (decor != null) {
                decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
            }
        }
    }

    private LinearLayout buildHeaderCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedRect(C_CARD, dp(14), C_BORDER, dp(1)));
        card.setElevation(dp(2));
        card.setPadding(dp(14), dp(12), dp(14), dp(12));

        // 标题行：App 名 + 右侧状态胶囊
        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(this);
        title.setText("AVB 一键 Root");
        title.setTextSize(19f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(C_TEXT_PRIMARY);
        titleCol.addView(title);

        TextView sub = new TextView(this);
        sub.setText("iQOO Neo 9 (PD2338) · 原版 avbroot 引擎");
        sub.setTextSize(11.5f);
        sub.setTextColor(C_TEXT_SECONDARY);
        sub.setPadding(0, dp(2), 0, 0);
        titleCol.addView(sub);

        topRow.addView(titleCol, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        envBadgeView = new TextView(this);
        envBadgeView.setText("检测中");
        envBadgeView.setTextSize(11f);
        envBadgeView.setTypeface(Typeface.DEFAULT_BOLD);
        envBadgeView.setPadding(dp(10), dp(4), dp(10), dp(4));
        envBadgeView.setTextColor(C_TEXT_SECONDARY);
        envBadgeView.setBackground(roundedRect(C_NEUTRAL_SOFT, dp(999), 0, 0));
        topRow.addView(envBadgeView);

        card.addView(topRow);

        // 设备实时信息行
        deviceSummaryView = new TextView(this);
        deviceSummaryView.setText("正在读取实时设备与槽位状态…");
        deviceSummaryView.setTextSize(11.5f);
        deviceSummaryView.setTextColor(C_TEXT_SECONDARY);
        deviceSummaryView.setPadding(0, dp(8), 0, dp(8));
        card.addView(deviceSummaryView);

        // 进度条行
        LinearLayout progRow = new LinearLayout(this);
        progRow.setOrientation(LinearLayout.HORIZONTAL);
        progRow.setGravity(Gravity.CENTER_VERTICAL);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(6);
        progressBar.setProgress(0);
        progressBar.setProgressTintList(ColorStateList.valueOf(C_ACCENT));
        progressBar.setProgressBackgroundTintList(ColorStateList.valueOf(C_NEUTRAL_SOFT));
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
                0, dp(6), 1f);
        pbLp.rightMargin = dp(10);
        progRow.addView(progressBar, pbLp);

        progressLabelView = new TextView(this);
        progressLabelView.setText("0 / 6 步");
        progressLabelView.setTextSize(11f);
        progressLabelView.setTypeface(Typeface.DEFAULT_BOLD);
        progressLabelView.setTextColor(C_TEXT_SECONDARY);
        progRow.addView(progressLabelView);

        card.addView(progRow);
        return card;
    }

    private StepCard buildStepCard(int index) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        card.setClickable(true);
        card.setFocusable(true);

        // 左侧序号圆形徽章
        TextView numBadge = new TextView(this);
        numBadge.setText(Integer.toString(index + 1));
        numBadge.setTextSize(13f);
        numBadge.setTypeface(Typeface.DEFAULT_BOLD);
        numBadge.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(dp(28), dp(28));
        badgeLp.rightMargin = dp(12);
        card.addView(numBadge, badgeLp);

        // 中部标题与副标题
        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);

        TextView titleView = new TextView(this);
        titleView.setText(STEP_TITLES[index]);
        titleView.setTextSize(14f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        textCol.addView(titleView);

        TextView subtitleView = new TextView(this);
        subtitleView.setText(STEP_SUBTITLES[index]);
        subtitleView.setTextSize(11f);
        subtitleView.setPadding(0, dp(2), 0, 0);
        subtitleView.setMaxLines(2);
        subtitleView.setEllipsize(TextUtils.TruncateAt.END);
        textCol.addView(subtitleView);

        LinearLayout.LayoutParams colLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        colLp.rightMargin = dp(8);
        card.addView(textCol, colLp);

        // 右侧状态胶囊
        TextView statusPill = new TextView(this);
        statusPill.setTextSize(11f);
        statusPill.setTypeface(Typeface.DEFAULT_BOLD);
        statusPill.setPadding(dp(9), dp(4), dp(9), dp(4));
        card.addView(statusPill);

        return new StepCard(card, numBadge, titleView, subtitleView, statusPill);
    }

    private LinearLayout buildTerminalCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedRect(C_TERM_BG, dp(14), 0, 0));
        card.setElevation(dp(2));

        // 终端顶栏：标题 + 复制日志 + 停止按钮
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackground(topRoundedRect(C_TERM_HEADER, dp(14)));
        bar.setPadding(dp(12), dp(7), dp(10), dp(7));

        TextView barTitle = new TextView(this);
        barTitle.setText("运行日志");
        barTitle.setTextSize(11.5f);
        barTitle.setTypeface(Typeface.DEFAULT_BOLD);
        barTitle.setTextColor(0xFFCBD5E1);
        bar.addView(barTitle, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView copyBtn = makeChipButton("复制日志", 0xFF334155, 0xFFE2E8F0);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyLogsToClipboard();
            }
        });
        LinearLayout.LayoutParams cpLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cpLp.rightMargin = dp(6);
        bar.addView(copyBtn, cpLp);

        stopBtn = makeChipButton("停止", 0xFF334155, 0xFF94A3B8);
        stopBtn.setOnClickListener(new Click(session, Click.STOP));
        bar.addView(stopBtn);

        card.addView(bar);

        // 终端内容区
        logView = new TextView(this);
        logView.setTextSize(10.5f);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextColor(C_TERM_TEXT);
        logView.setLineSpacing(dp(2), 1f);
        logView.setTextIsSelectable(true);
        logView.setPadding(dp(12), dp(8), dp(12), dp(10));

        logScroll = new ScrollView(this);
        logScroll.addView(logView);
        card.addView(logScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        return card;
    }

    private TextView makeChipButton(String text, int bgColor, int textColor) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(11f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setTextColor(textColor);
        tv.setPadding(dp(10), dp(4), dp(10), dp(4));
        tv.setBackground(rippleRounded(bgColor, 0x33FFFFFF, dp(8), 0, 0));
        tv.setClickable(true);
        tv.setFocusable(true);
        return tv;
    }

    private void copyLogsToClipboard() {
        String text = session != null ? session.dumpLogsText() : "";
        if (text.trim().isEmpty()) {
            Toast.makeText(this, "当前暂无日志可复制", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("AVB-Flash-Log", text));
            Toast.makeText(this, "已复制运行日志到剪贴板", Toast.LENGTH_SHORT).show();
        }
    }

    private void showPrepareKeyChooser() {
        if (isFinishing() || isDestroyed()) return;
        new AlertDialog.Builder(this)
                .setTitle("③ 准备签名密钥")
                .setMessage("可复用已有/自动生成新的 RSA-2048 密钥，或从手机文件管理器导入电脑备份的无密码 PKCS#8 PEM 私钥（如 avb_private.pem / avb.key）。")
                .setPositiveButton("使用已有 / 生成新密钥", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        session.launch(Click.PREPARE_KEY);
                    }
                })
                .setNeutralButton("从文件导入私钥", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        intent.setType("*/*");
                        startActivityForResult(intent, REQ_IMPORT_KEY);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_IMPORT_KEY && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            try {
                InputStream in = getContentResolver().openInputStream(uri);
                if (in == null) {
                    session.log("✗ 无法打开所选私钥文件");
                    return;
                }
                try {
                    ByteArrayOutputStream buf = new ByteArrayOutputStream();
                    byte[] tmp = new byte[4096];
                    int n;
                    int total = 0;
                    while ((n = in.read(tmp)) > 0) {
                        total += n;
                        if (total > 65536) {
                            session.log("✗ 所选文件过大（>64 KB），不是有效的 PEM 私钥文件");
                            return;
                        }
                        buf.write(tmp, 0, n);
                    }
                    String pemText = new String(buf.toByteArray(), StandardCharsets.UTF_8);
                    session.launchImportKey(pemText);
                } finally {
                    in.close();
                }
            } catch (Exception e) {
                session.log("✗ 读取私钥文件失败: " + e.getMessage());
            }
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        cancelActiveDialog();
        if (session != null) {
            session.detach(this);
        }
    }

    // ------------------------------------------------------------ UI 渲染

    void replayLogs(List<String> lines) {
        if (logView == null || lines == null) return;
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            appendColoredLine(ssb, lines.get(i));
        }
        logView.setText(ssb);
        scrollLogsToBottom();
    }

    void appendLog(String line) {
        if (logView == null) return;
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        appendColoredLine(ssb, line);
        logView.append(ssb);
        scrollLogsToBottom();
    }

    private static void appendColoredLine(SpannableStringBuilder ssb, String line) {
        if (line == null) return;
        int start = ssb.length();
        ssb.append(line).append('\n');
        String t = line.trim();
        int color = C_TERM_TEXT;
        if (t.startsWith("✓")) {
            color = C_TERM_OK;
        } else if (t.startsWith("✗")) {
            color = C_TERM_ERR;
        } else if (t.startsWith("⚠")) {
            color = C_TERM_WARN;
        } else if (t.startsWith("===") || t.startsWith("—") || t.startsWith("→") || t.startsWith("【")) {
            color = C_TERM_INFO;
        }
        if (color != C_TERM_TEXT) {
            ssb.setSpan(new ForegroundColorSpan(color), start, ssb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
    }

    private void scrollLogsToBottom() {
        if (logScroll != null) {
            logScroll.post(new Runnable() {
                @Override
                public void run() {
                    logScroll.fullScroll(View.FOCUS_DOWN);
                }
            });
        }
    }

    void applyUiState(FlashEngine.UiState st) {
        if (stepCards == null || st == null) return;

        // 1) 顶部状态徽章 + 设备摘要
        if (st.operationRunning) {
            setBadge(envBadgeView, "执行中", C_ACCENT_SOFT, C_ACCENT);
            deviceSummaryView.setTextColor(C_ACCENT);
            deviceSummaryView.setText("⏳ 正在执行：" + st.activeOperation + "（已锁定其余步骤）");
        } else if (st.flashIncomplete) {
            setBadge(envBadgeView, "刷写中断", C_DANGER_SOFT, C_DANGER);
            deviceSummaryView.setTextColor(C_DANGER);
            deviceSummaryView.setText("⚠ 上次刷写未完成：已锁定 ①~④ 与 ⑥ 重启！请直接执行 ⑤ 完成恢复");
        } else if (st.envWarning != null && !st.envWarning.isEmpty()) {
            setBadge(envBadgeView, "环境异常", C_WARN_SOFT, C_WARN);
            deviceSummaryView.setTextColor(C_WARN);
            deviceSummaryView.setText("⚠ " + st.envWarning);
        } else if (st.liveIdentity != null) {
            setBadge(envBadgeView, "就绪", C_SUCCESS_SOFT, C_SUCCESS);
            deviceSummaryView.setTextColor(C_TEXT_SECONDARY);
            deviceSummaryView.setText(st.liveIdentity.summary() + "  ·  " + session.engine.sharedBase());
        } else {
            setBadge(envBadgeView, "检测中", C_NEUTRAL_SOFT, C_TEXT_SECONDARY);
            deviceSummaryView.setTextColor(C_TEXT_SECONDARY);
            deviceSummaryView.setText("正在读取实时设备与槽位状态…");
        }

        // 2) 顶部进度条
        int doneCount = 0;
        for (int i = 0; i < 5; i++) {
            if (st.done[i]) doneCount++;
        }
        if (st.operationRunning) {
            progressBar.setIndeterminate(true);
            progressLabelView.setText("运行中…");
            progressLabelView.setTextColor(C_ACCENT);
        } else {
            progressBar.setIndeterminate(false);
            progressBar.setProgress(doneCount);
            progressLabelView.setText(doneCount + " / 6 步");
            progressLabelView.setTextColor(doneCount == 5 ? C_SUCCESS : C_TEXT_SECONDARY);
        }

        // 3) 停止按钮高亮状态
        if (stopBtn != null) {
            if (st.operationRunning) {
                stopBtn.setTextColor(0xFFFFFFFF);
                stopBtn.setBackground(rippleRounded(C_DANGER, 0x33FFFFFF, dp(8), 0, 0));
                stopBtn.setEnabled(true);
            } else {
                stopBtn.setTextColor(0xFF94A3B8);
                stopBtn.setBackground(roundedRect(0xFF334155, dp(8), 0, 0));
                stopBtn.setEnabled(false);
            }
        }

        // 4) 六步流程卡片样式
        int nextStepIdx = -1;
        for (int i = 0; i < 6; i++) {
            boolean done = (i < 5) ? st.done[i] : false;
            if (st.enabled[i] && !done) {
                nextStepIdx = i;
                break;
            }
        }

        for (int i = 0; i < 6; i++) {
            StepCard c = stepCards[i];
            boolean enabled = st.enabled[i];
            boolean done = (i < 5) ? st.done[i] : false;
            boolean isDangerStep = (i == 4);
            boolean isCurrentNext = (i == nextStepIdx);

            c.root.setEnabled(enabled);
            c.root.setClickable(enabled);

            String title = STEP_TITLES[i];
            String sub = STEP_SUBTITLES[i];
            if (st.flashIncomplete && !st.operationRunning) {
                if (i == 4) {
                    title = "恢复 / 继续刷入并验证";
                    sub = "检测到上次刷写中断，继续补齐剩余分区并真机核验";
                } else if (i == 5) {
                    sub = "刷写未完成，重启已安全锁定";
                } else {
                    sub = "刷写中断恢复期已锁定，以保护恢复清单";
                }
            }
            c.titleView.setText(title);
            c.subtitleView.setText(sub);

            if (!enabled) {
                c.root.setBackground(roundedRect(C_CARD_DISABLED, dp(12), C_BORDER, dp(1)));
                c.root.setElevation(0f);
                c.numBadge.setText(done ? "✓" : Integer.toString(i + 1));
                c.numBadge.setBackground(circle(done ? C_SUCCESS_SOFT : C_NEUTRAL_SOFT));
                c.numBadge.setTextColor(done ? C_SUCCESS : C_TEXT_MUTED);
                c.titleView.setTextColor(C_TEXT_MUTED);
                c.subtitleView.setTextColor(C_TEXT_MUTED);
                setBadge(c.statusPill,
                        st.flashIncomplete ? "已锁定" : (done ? "已完成" : "未解锁"),
                        C_NEUTRAL_SOFT, C_TEXT_MUTED);
            } else if (done) {
                c.root.setBackground(rippleRounded(C_CARD, 0x1A15803D, dp(12), 0xFFBBF7D0, dp(1)));
                c.root.setElevation(dp(1));
                c.numBadge.setText("✓");
                c.numBadge.setBackground(circle(C_SUCCESS_SOFT));
                c.numBadge.setTextColor(C_SUCCESS);
                c.titleView.setTextColor(C_TEXT_PRIMARY);
                c.subtitleView.setTextColor(C_TEXT_SECONDARY);
                setBadge(c.statusPill, "已完成", C_SUCCESS_SOFT, C_SUCCESS);
            } else if (isDangerStep) {
                c.root.setBackground(rippleRounded(0xFFFFF5F5, 0x26DC2626, dp(12), 0xFFFCA5A5, dp(1)));
                c.root.setElevation(dp(2));
                c.numBadge.setText(Integer.toString(i + 1));
                c.numBadge.setBackground(circle(C_DANGER));
                c.numBadge.setTextColor(0xFFFFFFFF);
                c.titleView.setTextColor(C_DANGER);
                c.subtitleView.setTextColor(0xFF991B1B);
                setBadge(c.statusPill, st.flashIncomplete ? "立即续刷" : "危险操作", C_DANGER, 0xFFFFFFFF);
            } else if (isCurrentNext) {
                c.root.setBackground(rippleRounded(C_CARD, 0x222563EB, dp(12), C_ACCENT, dp(1)));
                c.root.setElevation(dp(2));
                c.numBadge.setText(Integer.toString(i + 1));
                c.numBadge.setBackground(circle(C_ACCENT));
                c.numBadge.setTextColor(0xFFFFFFFF);
                c.titleView.setTextColor(C_TEXT_PRIMARY);
                c.subtitleView.setTextColor(C_TEXT_SECONDARY);
                setBadge(c.statusPill, i == 5 ? "重启" : "开始", C_ACCENT, 0xFFFFFFFF);
            } else {
                c.root.setBackground(rippleRounded(C_CARD, 0x1A2563EB, dp(12), C_BORDER, dp(1)));
                c.root.setElevation(dp(1));
                c.numBadge.setText(Integer.toString(i + 1));
                c.numBadge.setBackground(circle(C_ACCENT_SOFT));
                c.numBadge.setTextColor(C_ACCENT);
                c.titleView.setTextColor(C_TEXT_PRIMARY);
                c.subtitleView.setTextColor(C_TEXT_SECONDARY);
                setBadge(c.statusPill, "可执行", C_ACCENT_SOFT, C_ACCENT);
            }
        }
    }

    private void setBadge(TextView tv, String text, int bgColor, int textColor) {
        tv.setText(text);
        tv.setTextColor(textColor);
        tv.setBackground(roundedRect(bgColor, dp(999), 0, 0));
    }

    // ------------------------------------------------------------ Drawable & 尺寸工具

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private static GradientDrawable roundedRect(int fillColor, int radiusPx, int strokeColor, int strokePx) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fillColor);
        d.setCornerRadius(radiusPx);
        if (strokePx > 0) {
            d.setStroke(strokePx, strokeColor);
        }
        return d;
    }

    private static GradientDrawable topRoundedRect(int fillColor, int radiusPx) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fillColor);
        d.setCornerRadii(new float[]{radiusPx, radiusPx, radiusPx, radiusPx, 0, 0, 0, 0});
        return d;
    }

    private static GradientDrawable circle(int fillColor) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.OVAL);
        d.setColor(fillColor);
        return d;
    }

    private static RippleDrawable rippleRounded(int fillColor, int rippleColor, int radiusPx,
                                                int strokeColor, int strokePx) {
        GradientDrawable content = roundedRect(fillColor, radiusPx, strokeColor, strokePx);
        return new RippleDrawable(ColorStateList.valueOf(rippleColor), content, null);
    }

    // ------------------------------------------------------------ 点击事件

    static final class Click implements View.OnClickListener {
        static final int BACKUP = 1, CHECK_PATCH = 2, PREPARE_KEY = 3, BUILD_PACKAGE = 4,
                FLASH = 5, REBOOT = 6, STOP = 7;

        private final Session session;
        private final int what;

        Click(Session session, int what) {
            this.session = session;
            this.what = what;
        }

        @Override
        public void onClick(View v) {
            if (what == STOP) {
                session.requestStop();
                return;
            }
            session.launch(what);
        }
    }

    // ------------------------------------------------------------ 弹窗封装

    void cancelActiveDialog() {
        final AlertDialog d = activeDialog;
        if (d != null) {
            session.ui.post(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (d.isShowing()) d.dismiss();
                    } catch (Exception ignored) {
                    }
                }
            });
            activeDialog = null;
        }
        Gate g = activeDialogGate;
        if (g != null) {
            g.accepted = false;
            g.latch.countDown();
            activeDialogGate = null;
        }
    }

    boolean showCountdownDialog(final String title, final String message, final String okLabel)
            throws Exception {
        final Gate g = new Gate();
        activeDialogGate = g;
        session.ui.post(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isDestroyed()) {
                    g.accepted = false;
                    g.latch.countDown();
                    return;
                }
                TextView tv = new TextView(MainActivity.this);
                tv.setText(message);
                tv.setTextSize(13f);
                tv.setTextColor(C_TEXT_PRIMARY);
                tv.setLineSpacing(dp(3), 1f);
                tv.setPadding(dp(20), dp(12), dp(20), dp(6));
                ScrollView sv = new ScrollView(MainActivity.this);
                sv.addView(tv);
                int maxH = getResources().getDisplayMetrics().heightPixels * 55 / 100;
                sv.setLayoutParams(new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, maxH));

                final boolean isDanger = title != null && title.contains("危险");
                final AlertDialog d = new AlertDialog.Builder(MainActivity.this)
                        .setTitle(title)
                        .setView(sv)
                        .setPositiveButton("请等待…", null)
                        .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                g.accepted = false;
                                g.latch.countDown();
                            }
                        })
                        .setCancelable(false)
                        .create();
                activeDialog = d;
                d.show();
                final Button pos = d.getButton(AlertDialog.BUTTON_POSITIVE);
                if (pos == null) {
                    g.accepted = false;
                    g.latch.countDown();
                    return;
                }
                pos.setEnabled(false);
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        for (int i = COUNTDOWN_SEC; i > 0; i--) {
                            if (g.latch.getCount() == 0 || isFinishing() || isDestroyed()) return;
                            final int sec = i;
                            session.ui.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (d.isShowing()) pos.setText("还需 " + sec + " 秒…");
                                }
                            });
                            try {
                                Thread.sleep(1000);
                            } catch (InterruptedException e) {
                                return;
                            }
                        }
                        if (g.latch.getCount() == 0 || isFinishing() || isDestroyed()) return;
                        session.ui.post(new Runnable() {
                            @Override
                            public void run() {
                                if (!d.isShowing()) return;
                                pos.setText(okLabel);
                                if (isDanger) {
                                    pos.setTextColor(C_DANGER);
                                }
                                pos.setOnClickListener(new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        g.accepted = true;
                                        d.dismiss();
                                        g.latch.countDown();
                                    }
                                });
                                pos.setEnabled(true);
                            }
                        });
                    }
                }, "avbflash-ticker").start();
            }
        });
        g.latch.await();
        if (activeDialogGate == g) activeDialogGate = null;
        activeDialog = null;
        return g.accepted;
    }

    void showInfoDialog(final String title, final String message) {
        session.ui.post(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isDestroyed()) return;
                TextView tv = new TextView(MainActivity.this);
                tv.setText(message);
                tv.setTextSize(13f);
                tv.setTextColor(C_TEXT_PRIMARY);
                tv.setLineSpacing(dp(3), 1f);
                tv.setPadding(dp(20), dp(12), dp(20), dp(6));
                ScrollView sv = new ScrollView(MainActivity.this);
                sv.addView(tv);
                int maxH = getResources().getDisplayMetrics().heightPixels * 55 / 100;
                sv.setLayoutParams(new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, maxH));
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(title)
                        .setView(sv)
                        .setPositiveButton("知道了", null)
                        .show();
            }
        });
    }

    boolean showRebootDialog(final String title, final String message) throws Exception {
        final Gate g = new Gate();
        activeDialogGate = g;
        session.ui.post(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isDestroyed()) {
                    g.accepted = false;
                    g.latch.countDown();
                    return;
                }
                TextView tv = new TextView(MainActivity.this);
                tv.setText(message);
                tv.setTextSize(13f);
                tv.setTextColor(C_TEXT_PRIMARY);
                tv.setLineSpacing(dp(3), 1f);
                tv.setPadding(dp(20), dp(12), dp(20), dp(6));
                ScrollView sv = new ScrollView(MainActivity.this);
                sv.addView(tv);
                int maxH = getResources().getDisplayMetrics().heightPixels * 58 / 100;
                sv.setLayoutParams(new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, maxH));

                AlertDialog d = new AlertDialog.Builder(MainActivity.this)
                        .setTitle(title)
                        .setView(sv)
                        .setCancelable(false)
                        .setPositiveButton("立即重启", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                g.accepted = true;
                                g.latch.countDown();
                            }
                        })
                        .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                g.accepted = false;
                                g.latch.countDown();
                            }
                        })
                        .create();
                activeDialog = d;
                d.show();
                Button pos = d.getButton(AlertDialog.BUTTON_POSITIVE);
                if (pos != null) {
                    pos.setTextColor(C_ACCENT);
                }
            }
        });
        g.latch.await();
        if (activeDialogGate == g) activeDialogGate = null;
        activeDialog = null;
        return g.accepted;
    }
}
