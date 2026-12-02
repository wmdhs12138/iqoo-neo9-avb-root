package com.local.avbflash;

import android.app.Activity;
import android.app.AlertDialog;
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
import java.util.concurrent.CountDownLatch;

/**
 * AVB 一键 Root（PD2338）UI 壳层。
 * 所有业务逻辑、私有状态管理、校验与刷写控制均委托给 {@link FlashEngine}。
 */
public class MainActivity extends Activity implements FlashEngine.UiCallbacks {

    static final int COUNTDOWN_SEC = 10;

    static final String[] STEP_LABELS = {
            "① 备份原厂镜像（devinfo + 7 个链式分区）",
            "② 检查修补后的 init_boot",
            "③ 生成签名文件（记得备份私钥）",
            "④ 全签名备份镜像",
            "⑤ 刷入（危险）",
            "⑥ 重启"
    };

    private TextView statusView;
    private TextView logView;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;
    private Button[] stepBtns;
    private FlashEngine engine;
    private volatile Gate activeGate;
    private boolean loggedIncompleteOnStart = false;

    static final class Gate {
        final CountDownLatch latch = new CountDownLatch(1);
        volatile boolean accepted = false;
    }

    // ------------------------------------------------------------ 生命周期

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        File privateRoot = new File(getFilesDir(), "avbroot");
        engine = new FlashEngine(new Shell(), privateRoot, getCacheDir(), this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(12 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("AVB 一键 Root · PD2338");
        title.setTextSize(18);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("共享目录：" + engine.sharedBase() + "  |  状态存于应用私有目录");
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

        stepBtns[0].setOnClickListener(new Click(this, Click.BACKUP));
        stepBtns[1].setOnClickListener(new Click(this, Click.CHECK_PATCH));
        stepBtns[2].setOnClickListener(new Click(this, Click.SIGN));
        stepBtns[3].setOnClickListener(new Click(this, Click.BACKUP_SIGNED));
        stepBtns[4].setOnClickListener(new Click(this, Click.FLASH));
        stepBtns[5].setOnClickListener(new Click(this, Click.REBOOT));
        bStop.setOnClickListener(new Click(this, Click.STOP));

        applyUiState(new FlashEngine.UiState());
        refreshSteps();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        Gate g = activeGate;
        if (g != null) {
            g.accepted = false;
            g.latch.countDown();
        }
        ui.removeCallbacksAndMessages(null);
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

    // ------------------------------------------------------------ 状态刷新

    void refreshSteps() {
        new Thread(new RefreshState(this)).start();
    }

    static final class RefreshState implements Runnable {
        private final MainActivity a;

        RefreshState(MainActivity a) {
            this.a = a;
        }

        @Override
        public void run() {
            final FlashEngine.UiState st = a.engine.computeUiState();
            a.ui.post(new Runnable() {
                @Override
                public void run() {
                    if (!a.isFinishing() && !a.isDestroyed()) {
                        a.applyUiState(st);
                    }
                }
            });
        }
    }

    void applyUiState(FlashEngine.UiState st) {
        if (stepBtns == null || st == null) return;

        if (statusView != null) {
            if (st.flashIncomplete) {
                statusView.setTextColor(Color.rgb(180, 30, 30));
                statusView.setText("⚠ 上次刷写未完成，重启已禁用！请重新执行 ⑤ 完成整套校验");
                if (!loggedIncompleteOnStart && st.flashSummary != null && !st.flashSummary.isEmpty()) {
                    loggedIncompleteOnStart = true;
                    log("⚠ 检测到未完成的刷写事务，已禁用重启：");
                    log(st.flashSummary);
                }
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
            if (i == 4 && st.flashIncomplete) {
                label = "⑤ 恢复/继续刷入（上次中断）";
            } else if (i == 5 && st.flashIncomplete) {
                label = "⑥ 重启（刷写未完成，已禁用）";
            } else {
                boolean done = (i < 5) ? st.done[i] : st.done[4];
                if (done) label = label + "   ✔";
            }
            stepBtns[i].setText(label);
            stepBtns[i].setEnabled(st.enabled[i]);
        }
    }

    // ------------------------------------------------------------ 事件调度

    static final class Click implements View.OnClickListener {
        static final int BACKUP = 1, CHECK_PATCH = 2, SIGN = 3, BACKUP_SIGNED = 4,
                FLASH = 5, REBOOT = 6, STOP = 7;

        private final MainActivity a;
        private final int what;

        Click(MainActivity a, int what) {
            this.a = a;
            this.what = what;
        }

        @Override
        public void onClick(View v) {
            if (what == STOP) {
                a.engine.requestStop();
                Gate g = a.activeGate;
                if (g != null) {
                    g.accepted = false;
                    g.latch.countDown();
                }
                return;
            }
            a.launch(what);
        }
    }

    void launch(int what) {
        if (busy) {
            log("正在执行，请等待…");
            return;
        }
        engine.clearAbort();
        busy = true;
        new Thread(new Job(this, what)).start();
    }

    static final class Job implements Runnable {
        private final MainActivity a;
        private final int what;

        Job(MainActivity a, int what) {
            this.a = a;
            this.what = what;
        }

        @Override
        public void run() {
            try {
                switch (what) {
                    case Click.BACKUP:
                        a.engine.runStepBackup();
                        break;
                    case Click.CHECK_PATCH:
                        a.engine.runStepCheckPatch();
                        break;
                    case Click.SIGN:
                        a.engine.runStepSign();
                        break;
                    case Click.BACKUP_SIGNED:
                        a.engine.runStepBackupSigned();
                        break;
                    case Click.FLASH:
                        a.engine.runStepFlash();
                        break;
                    case Click.REBOOT:
                        a.engine.runStepReboot();
                        break;
                    default:
                        break;
                }
            } catch (Exception e) {
                a.log("✗ 异常：" + e);
            } finally {
                a.busy = false;
                a.refreshSteps();
            }
        }
    }

    // ------------------------------------------------------------ FlashEngine.UiCallbacks

    @Override
    public void log(final String s) {
        ui.post(new Runnable() {
            @Override
            public void run() {
                if (logView == null || isFinishing() || isDestroyed()) return;
                logView.append(s + "\n");
                ScrollView sc = (ScrollView) logView.getParent();
                if (sc != null) sc.fullScroll(View.FOCUS_DOWN);
            }
        });
    }

    @Override
    public boolean confirmCountdown(String title, String message, String okLabel) throws Exception {
        if (isFinishing() || isDestroyed()) return false;
        Gate g = new Gate();
        activeGate = g;
        ui.post(new ShowCountdown(this, title, message, okLabel, g));
        g.latch.await();
        if (activeGate == g) activeGate = null;
        return g.accepted;
    }

    @Override
    public void showInfo(String title, String message) {
        if (isFinishing() || isDestroyed()) return;
        ui.post(new ShowInfo(this, title, message));
    }

    @Override
    public boolean confirmReboot(final String title, final String message) throws Exception {
        if (isFinishing() || isDestroyed()) return false;
        final Gate g = new Gate();
        activeGate = g;
        ui.post(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isDestroyed()) {
                    g.accepted = false;
                    g.latch.countDown();
                    return;
                }
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle(title)
                        .setMessage(message)
                        .setCancelable(false)
                        .setPositiveButton("重启", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                g.accepted = true;
                                g.latch.countDown();
                            }
                        })
                        .setNegativeButton("取消", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                g.accepted = false;
                                g.latch.countDown();
                            }
                        })
                        .show();
            }
        });
        g.latch.await();
        if (activeGate == g) activeGate = null;
        return g.accepted;
    }

    // ------------------------------------------------------------ 通用弹窗

    static final class ShowCountdown implements Runnable {
        private final MainActivity a;
        private final String title;
        private final String message;
        private final String okLabel;
        private final Gate g;

        ShowCountdown(MainActivity a, String title, String message, String okLabel, Gate g) {
            this.a = a;
            this.title = title;
            this.message = message;
            this.okLabel = okLabel;
            this.g = g;
        }

        @Override
        public void run() {
            if (a.isFinishing() || a.isDestroyed()) {
                g.accepted = false;
                g.latch.countDown();
                return;
            }
            float density = a.getResources().getDisplayMetrics().density;
            TextView tv = new TextView(a);
            tv.setText(message);
            tv.setTextSize(12.5f);
            tv.setPadding(Math.round(18 * density), Math.round(8 * density),
                    Math.round(18 * density), 0);
            ScrollView sv = new ScrollView(a);
            sv.addView(tv);
            int maxH = a.getResources().getDisplayMetrics().heightPixels * 6 / 10;
            sv.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, maxH));

            AlertDialog d = new AlertDialog.Builder(a)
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
            d.show();
            Button pos = d.getButton(AlertDialog.BUTTON_POSITIVE);
            if (pos == null) {
                g.accepted = false;
                g.latch.countDown();
                return;
            }
            pos.setEnabled(false);
            new Thread(new Ticker(a, d, pos, okLabel, g)).start();
        }
    }

    static final class Ticker implements Runnable {
        private final MainActivity a;
        private final AlertDialog dialog;
        private final Button pos;
        private final String okLabel;
        private final Gate g;

        Ticker(MainActivity a, AlertDialog dialog, Button pos, String okLabel, Gate g) {
            this.a = a;
            this.dialog = dialog;
            this.pos = pos;
            this.okLabel = okLabel;
            this.g = g;
        }

        @Override
        public void run() {
            for (int i = COUNTDOWN_SEC; i > 0; i--) {
                if (g.latch.getCount() == 0 || a.isFinishing() || a.isDestroyed()) return;
                final int sec = i;
                a.ui.post(new Runnable() {
                    @Override
                    public void run() {
                        if (dialog.isShowing()) {
                            pos.setText("还需 " + sec + " 秒…");
                        }
                    }
                });
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    return;
                }
            }
            if (g.latch.getCount() == 0 || a.isFinishing() || a.isDestroyed()) return;
            a.ui.post(new Runnable() {
                @Override
                public void run() {
                    if (!dialog.isShowing()) return;
                    pos.setText(okLabel);
                    pos.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            g.accepted = true;
                            dialog.dismiss();
                            g.latch.countDown();
                        }
                    });
                    pos.setEnabled(true);
                }
            });
        }
    }

    static final class ShowInfo implements Runnable {
        private final MainActivity a;
        private final String title;
        private final String message;

        ShowInfo(MainActivity a, String title, String message) {
            this.a = a;
            this.title = title;
            this.message = message;
        }

        @Override
        public void run() {
            if (a.isFinishing() || a.isDestroyed()) return;
            float density = a.getResources().getDisplayMetrics().density;
            TextView tv = new TextView(a);
            tv.setText(message);
            tv.setTextSize(12.5f);
            tv.setPadding(Math.round(18 * density), Math.round(8 * density),
                    Math.round(18 * density), 0);
            ScrollView sv = new ScrollView(a);
            sv.addView(tv);
            int maxH = a.getResources().getDisplayMetrics().heightPixels * 6 / 10;
            sv.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, maxH));
            new AlertDialog.Builder(a)
                    .setTitle(title)
                    .setView(sv)
                    .setPositiveButton("知道了", null)
                    .show();
        }
    }
}
