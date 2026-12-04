package com.local.avbflash;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.method.ScrollingMovementMethod;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/**
 * AVB 一键 Root（PD2338）UI 壳层。
 *
 * 进程级单实例 {@link Session} 持有唯一的 {@link FlashEngine}、后台任务状态与日志缓冲，
 * 确保 Android 重建 Activity 时不会并发启动第二个写任务，新 Activity 自动重新附着到运行中的任务。
 */
public class MainActivity extends Activity {

    static final int COUNTDOWN_SEC = 10;

    static final String[] STEP_LABELS = {
            "① 备份当前分区（devinfo + 7 个链式分区）",
            "② 验收修补后的 init_boot",
            "③ 准备签名密钥（记得备份私钥）",
            "④ 签名备份镜像并生成刷写包",
            "⑤ 刷入并验证（危险）",
            "⑥ 重启"
    };

    private TextView statusView;
    private TextView logView;
    private Button[] stepBtns;
    private Session session;
    private volatile Gate activeDialogGate;
    private volatile AlertDialog activeDialog;

    static final class Gate {
        final CountDownLatch latch = new CountDownLatch(1);
        volatile boolean accepted = false;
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
        session = Session.get(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(12 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("AVB 一键 Root · PD2338");
        title.setTextSize(18);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("共享目录：" + session.engine.sharedBase() + "  |  状态存于应用私有目录");
        sub.setTextSize(10);
        sub.setTextColor(Color.GRAY);
        sub.setPadding(0, 4, 0, 2);
        root.addView(sub);

        statusView = new TextView(this);
        statusView.setText("正在读取实时设备与槽位状态…");
        statusView.setTextSize(11);
        statusView.setTextColor(Color.DKGRAY);
        statusView.setPadding(0, 2, 0, 6);
        root.addView(statusView);

        stepBtns = new Button[6];
        for (int i = 0; i < 6; i++) {
            Button b = new Button(this);
            b.setText(STEP_LABELS[i]);
            stepBtns[i] = b;
            root.addView(compact(b));
        }

        Button bStop = new Button(this);
        bStop.setText("停止");
        root.addView(compact(bStop));

        logView = new TextView(this);
        logView.setTextSize(10f);
        logView.setTextIsSelectable(true);
        logView.setMovementMethod(new ScrollingMovementMethod());
        logView.setPadding(0, 8, 0, 0);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(logView);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        stepBtns[0].setOnClickListener(new Click(session, Click.BACKUP));
        stepBtns[1].setOnClickListener(new Click(session, Click.CHECK_PATCH));
        stepBtns[2].setOnClickListener(new Click(session, Click.PREPARE_KEY));
        stepBtns[3].setOnClickListener(new Click(session, Click.BUILD_PACKAGE));
        stepBtns[4].setOnClickListener(new Click(session, Click.FLASH));
        stepBtns[5].setOnClickListener(new Click(session, Click.REBOOT));
        bStop.setOnClickListener(new Click(session, Click.STOP));

        applyUiState(new FlashEngine.UiState());
        session.attach(this);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        cancelActiveDialog();
        if (session != null) {
            session.detach(this);
        }
    }

    private Button compact(Button b) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, Math.round(4 * getResources().getDisplayMetrics().density));
        b.setLayoutParams(lp);
        b.setTextSize(13);
        b.setAllCaps(false);
        return b;
    }

    // ------------------------------------------------------------ UI 渲染

    void replayLogs(List<String> lines) {
        if (logView == null || lines == null || lines.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            sb.append(lines.get(i)).append('\n');
        }
        logView.setText(sb.toString());
        ScrollView sc = (ScrollView) logView.getParent();
        if (sc != null) sc.fullScroll(View.FOCUS_DOWN);
    }

    void appendLog(String line) {
        if (logView == null) return;
        logView.append(line + "\n");
        ScrollView sc = (ScrollView) logView.getParent();
        if (sc != null) sc.fullScroll(View.FOCUS_DOWN);
    }

    void applyUiState(FlashEngine.UiState st) {
        if (stepBtns == null || st == null) return;

        if (statusView != null) {
            if (st.operationRunning) {
                statusView.setTextColor(Color.rgb(20, 90, 170));
                statusView.setText("⏳ 正在执行：" + st.activeOperation + "（任务唯一运行中，已锁定所有步骤）");
            } else if (st.flashIncomplete) {
                statusView.setTextColor(Color.rgb(180, 30, 30));
                statusView.setText("⚠ 上次刷写未完成：已锁定 ①~④ 与 ⑥ 重启！请直接执行 ⑤ 完成恢复");
            } else if (st.envWarning != null && !st.envWarning.isEmpty()) {
                statusView.setTextColor(Color.rgb(180, 90, 0));
                statusView.setText("⚠ " + st.envWarning);
            } else if (st.liveIdentity != null) {
                statusView.setTextColor(Color.rgb(30, 110, 50));
                statusView.setText("当前设备：" + st.liveIdentity.summary());
            }
        }

        for (int i = 0; i < 6; i++) {
            String label = STEP_LABELS[i];
            if (st.flashIncomplete && !st.operationRunning) {
                if (i < 4) {
                    label = label + "（刷写中断，已锁定）";
                } else if (i == 4) {
                    label = "⑤ 恢复/继续刷入并验证（上次中断）";
                } else {
                    label = "⑥ 重启（刷写未完成，已禁用）";
                }
            } else {
                boolean done = (i < 5) ? st.done[i] : st.done[4];
                if (done) label = label + "   ✔";
            }
            stepBtns[i].setText(label);
            stepBtns[i].setEnabled(st.enabled[i]);
        }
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
                float density = getResources().getDisplayMetrics().density;
                TextView tv = new TextView(MainActivity.this);
                tv.setText(message);
                tv.setTextSize(12.5f);
                tv.setPadding(Math.round(18 * density), Math.round(8 * density),
                        Math.round(18 * density), 0);
                ScrollView sv = new ScrollView(MainActivity.this);
                sv.addView(tv);
                int maxH = getResources().getDisplayMetrics().heightPixels * 6 / 10;
                sv.setLayoutParams(new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, maxH));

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
                float density = getResources().getDisplayMetrics().density;
                TextView tv = new TextView(MainActivity.this);
                tv.setText(message);
                tv.setTextSize(12.5f);
                tv.setPadding(Math.round(18 * density), Math.round(8 * density),
                        Math.round(18 * density), 0);
                ScrollView sv = new ScrollView(MainActivity.this);
                sv.addView(tv);
                int maxH = getResources().getDisplayMetrics().heightPixels * 6 / 10;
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
                AlertDialog d = new AlertDialog.Builder(MainActivity.this)
                        .setTitle(title)
                        .setMessage(message)
                        .setCancelable(false)
                        .setPositiveButton("重启", new DialogInterface.OnClickListener() {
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
            }
        });
        g.latch.await();
        if (activeDialogGate == g) activeDialogGate = null;
        activeDialog = null;
        return g.accepted;
    }
}
