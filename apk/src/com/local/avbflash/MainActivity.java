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
import java.io.FileOutputStream;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;

/**
 * AVB 一键 Root（PD2338）
 *
 *   ① 备份原厂镜像：devinfo + 7 个链式分区，并导出 init_boot_raw
 *   ② 检查修补后的 init_boot
 *   ③ 生成签名文件（提醒备份到手机之外）
 *   ④ 刷入（10 秒倒计时 + 危险性确认）
 *   ⑤ 重启
 */
public class MainActivity extends Activity {

    static final String BASE = "/sdcard/AVBRoot";
    static final String KEYS = BASE + "/keys";
    static final String WORK = BASE + "/work";
    static final String SIGNED = BASE + "/signed";
    static final String RAW_FILE = WORK + "/init_boot_raw.img";
    static final String PATCH_FILE = WORK + "/init_boot_patched.img";
    static final String BACKUP_SIGNED_PREFIX = BASE + "/signed_backup_";

    static final String[] PART = {"devinfo", "vbmeta", "vbmeta_system", "boot",
            "init_boot", "vendor_boot", "dtbo", "recovery"};
    static final boolean[] PART_SLOT = {false, true, true, true, true, true, true, true};

    static final int COUNTDOWN_SEC = 10;

    private TextView logView;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;
    private volatile boolean abort = false;
    private AvbKey key;
    private String slot = "_b";
    private Button[] stepBtns;
    private String lastSignedBackupDir;

    static final String[] STEP_LABELS = {
            "① 备份原厂镜像（devinfo + 7 个链式分区）",
            "② 检查修补后的 init_boot",
            "③ 生成签名文件（记得备份私钥）",
            "④ 全签名备份镜像",
            "⑤ 刷入（危险）",
            "⑥ 重启"
    };

    private volatile Gate gate;

    static class Gate {
        final CountDownLatch latch = new CountDownLatch(1);
        volatile boolean accepted = false;
    }

    // ------------------------------------------------------------ 生命周期

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(12 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("AVB 一键 Root · PD2338");
        title.setTextSize(18);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("目录：" + BASE);
        sub.setTextSize(10);
        sub.setTextColor(Color.GRAY);
        sub.setPadding(0, 4, 0, 6);
        root.addView(sub);

        Button b1 = new Button(this);
        b1.setText(STEP_LABELS[0]);
        Button b2 = new Button(this);
        b2.setText(STEP_LABELS[1]);
        Button b3 = new Button(this);
        b3.setText(STEP_LABELS[2]);
        Button b4 = new Button(this);
        b4.setText(STEP_LABELS[3]);
        Button b5 = new Button(this);
        b5.setText(STEP_LABELS[4]);
        Button b6 = new Button(this);
        b6.setText(STEP_LABELS[5]);
        stepBtns = new Button[]{b1, b2, b3, b4, b5, b6};
        root.addView(compact(b1));
        root.addView(compact(b2));
        root.addView(compact(b3));
        root.addView(compact(b4));
        root.addView(compact(b5));
        root.addView(compact(b6));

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

        b1.setOnClickListener(new Click(this, Click.BACKUP));
        b2.setOnClickListener(new Click(this, Click.CHECK_PATCH));
        b3.setOnClickListener(new Click(this, Click.SIGN));
        b4.setOnClickListener(new Click(this, Click.BACKUP_SIGNED));
        b5.setOnClickListener(new Click(this, Click.FLASH));
        b6.setOnClickListener(new Click(this, Click.REBOOT));
        bStop.setOnClickListener(new Click(this, Click.STOP));

        applyState(new boolean[5]);
        refreshSteps();
    }

    // ------------------------------------------------- 步骤完成状态（前置校验）

    static final String STATE_DIR = BASE + "/state";

    private boolean hasMarker(String name) {
        return Shell.run("test -f " + STATE_DIR + "/" + name + " && echo yes").out.contains("yes");
    }

    private String readMarker(String name) {
        return Shell.run("cat " + STATE_DIR + "/" + name + " 2>/dev/null").out;
    }

    private static String markerValue(String text, String key) {
        if (text == null) return "";
        String[] lines = text.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i].trim();
            if (l.startsWith(key)) return l.substring(key.length()).trim();
        }
        return "";
    }

    private void writeMarker(String name, String content) {
        writeText("state/" + name, content);
    }

    /** 清掉 from..5 的完成标记（重跑某步时让后续步骤失效） */
    private void clearMarkers(int from) {
        StringBuilder sb = new StringBuilder("mkdir -p " + STATE_DIR + "; ");
        for (int i = from; i <= 5; i++) {
            sb.append("rm -f ").append(STATE_DIR).append("/s").append(i).append("_ok; ");
        }
        Shell.run(sb.toString());
    }

    private boolean[] computeState() {
        boolean[] st = new boolean[5];
        String m;

        if (hasMarker("s1_ok") && Shell.fileSize(RAW_FILE) > 0) {
            m = markerValue(readMarker("s1_ok"), "raw_md5=");
            if (!m.isEmpty() && m.equals(Shell.md5File(RAW_FILE))) st[0] = true;
        }
        if (st[0] && hasMarker("s2_ok") && Shell.fileSize(PATCH_FILE) > 0) {
            m = markerValue(readMarker("s2_ok"), "patch_md5=");
            if (!m.isEmpty() && m.equals(Shell.md5File(PATCH_FILE))) st[1] = true;
        }
        if (st[1] && hasMarker("s3_ok")) {
            boolean all = true;
            for (int i = 0; i < PART.length; i++) {
                if (Shell.fileSize(SIGNED + "/" + PART[i] + ".img") <= 0) all = false;
            }
            st[2] = all;
        }
        if (st[2] && hasMarker("s4_ok")) {
            String dir = markerValue(readMarker("s4_ok"), "dir=");
            if (!dir.isEmpty()
                    && Shell.run("test -d '" + dir + "' && echo yes").out.contains("yes")) {
                st[3] = true;
            }
        }
        if (st[3] && hasMarker("s5_ok")) st[4] = true;
        return st;
    }

    void refreshSteps() {
        new Thread(new RefreshState(this)).start();
    }

    static class RefreshState implements Runnable {
        private final MainActivity a;

        RefreshState(MainActivity a) {
            this.a = a;
        }

        @Override
        public void run() {
            boolean[] st = a.computeState();
            a.ui.post(new ApplyState(a, st));
        }
    }

    static class ApplyState implements Runnable {
        private final MainActivity a;
        private final boolean[] st;

        ApplyState(MainActivity a, boolean[] st) {
            this.a = a;
            this.st = st;
        }

        @Override
        public void run() {
            a.applyState(st);
        }
    }

    /** st[0..4] = ①..⑤ 是否已完成 */
    void applyState(boolean[] st) {
        if (stepBtns == null) return;
        boolean[] enable = new boolean[6];
        enable[0] = true;
        enable[1] = st[0];
        enable[2] = st[1];
        enable[3] = st[2];
        enable[4] = st[3];
        enable[5] = st[4];
        for (int i = 0; i < 6; i++) {
            boolean done = (i < 5) ? st[i] : st[4];
            stepBtns[i].setText(STEP_LABELS[i] + (done ? "   ✔" : ""));
            stepBtns[i].setEnabled(enable[i]);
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

    @Override
    protected void onDestroy() {
        super.onDestroy();
        ui.removeCallbacksAndMessages(null);
    }

    // ------------------------------------------------------------ 事件

    static class Click implements View.OnClickListener {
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
                a.abort = true;
                a.log("已请求停止（当前这一步完成后中断）");
                return;
            }
            a.launch(what);
        }
    }

    static class Job implements Runnable {
        private final MainActivity a;
        private final int what;

        Job(MainActivity a, int what) {
            this.a = a;
            this.what = what;
        }

        @Override
        public void run() {
            try {
                a.execute(what);
            } catch (Exception e) {
                a.log("✗ 异常：" + e);
            } finally {
                a.busy = false;
                a.abort = false;
                a.refreshSteps();
            }
        }
    }

    static class Reboot implements Runnable {
        private final MainActivity a;

        Reboot(MainActivity a) {
            this.a = a;
        }

        @Override
        public void run() {
            Shell.run("reboot");
        }
    }

    static class LogPost implements Runnable {
        private final MainActivity a;
        private final String s;

        LogPost(MainActivity a, String s) {
            this.a = a;
            this.s = s;
        }

        @Override
        public void run() {
            a.logView.append(s + "\n");
            ScrollView sc = (ScrollView) a.logView.getParent();
            if (sc != null) sc.fullScroll(View.FOCUS_DOWN);
        }
    }

    // ------------------------------------------------------ 通用倒计时确认框

    static class ShowCountdown implements Runnable {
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
                    .setNegativeButton("取消", new CancelGate(g))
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

    static class CancelGate implements DialogInterface.OnClickListener {
        private final Gate g;

        CancelGate(Gate g) {
            this.g = g;
        }

        @Override
        public void onClick(DialogInterface d, int w) {
            g.accepted = false;
            g.latch.countDown();
        }
    }

    static class Ticker implements Runnable {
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
                a.ui.post(new SetButton(pos, "还需 " + i + " 秒…", null));
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    break;
                }
                if (g.latch.getCount() == 0) return;
            }
            a.ui.post(new SetButton(pos, okLabel, new AcceptGate(dialog, g)));
        }
    }

    static class SetButton implements Runnable {
        private final Button btn;
        private final String text;
        private final View.OnClickListener onClick;

        SetButton(Button btn, String text, View.OnClickListener onClick) {
            this.btn = btn;
            this.text = text;
            this.onClick = onClick;
        }

        @Override
        public void run() {
            btn.setText(text);
            if (onClick != null) {
                btn.setOnClickListener(onClick);
                btn.setEnabled(true);
            }
        }
    }

    static class AcceptGate implements View.OnClickListener {
        private final AlertDialog dialog;
        private final Gate g;

        AcceptGate(AlertDialog dialog, Gate g) {
            this.dialog = dialog;
            this.g = g;
        }

        @Override
        public void onClick(View v) {
            g.accepted = true;
            dialog.dismiss();
            g.latch.countDown();
        }
    }

    /** 普通提示框（不阻塞） */
    static class ShowInfo implements Runnable {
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

    static class RebootClick implements DialogInterface.OnClickListener {
        private final MainActivity a;

        RebootClick(MainActivity a) {
            this.a = a;
        }

        @Override
        public void onClick(DialogInterface d, int w) {
            a.log("重启中…");
            new Thread(new Reboot(a)).start();
        }
    }

    static class AskReboot implements Runnable {
        private final MainActivity a;

        AskReboot(MainActivity a) {
            this.a = a;
        }

        @Override
        public void run() {
            new AlertDialog.Builder(a)
                    .setTitle("确认重启？")
                    .setMessage("如果还没刷入第 ⑤ 步，重启不会改变任何东西。\n\n"
                            + "首次刷入新 key 后重启，会进入 recovery 并要求清空 data。\n"
                            + "清 data 会删除手机内的 " + KEYS + " 和 " + SIGNED + "。")
                    .setPositiveButton("重启", new RebootClick(a))
                    .setNegativeButton("取消", null)
                    .show();
        }
    }

    private boolean ask(String title, String message, String okLabel) throws Exception {
        Gate g = new Gate();
        gate = g;
        ui.post(new ShowCountdown(this, title, message, okLabel, g));
        g.latch.await();
        return g.accepted;
    }

    // ------------------------------------------------------------ 文案

    static final String BACKUP_TEXT =
            "点「开始备份」后，App 会做这些事：\n"
                    + "\n"
                    + "1) 检查环境\n"
                    + "   确认 root 权限、当前槽位（_a/_b）、分区是否齐全。\n"
                    + "\n"
                    + "2) 备份 devinfo 分区\n"
                    + "   devinfo 里存着解锁状态和 AVB 自定义公钥，\n"
                    + "   是回滚的关键，最先单独备份。\n"
                    + "\n"
                    + "3) 备份 7 个链式分区\n"
                    + "   vbmeta、vbmeta_system、boot、init_boot、\n"
                    + "   vendor_boot、dtbo、recovery\n"
                    + "   逐个原样导出，并记录 MD5 校验值。\n"
                    + "\n"
                    + "4) 导出待修补镜像\n"
                    + "   从 init_boot 去掉 AVB 校验尾，得到\n"
                    + "   " + RAW_FILE + "\n"
                    + "\n"
                    + "保存位置：\n"
                    + "   " + BASE + "/backup_<时间>/\n"
                    + "\n"
                    + "————————————————\n"
                    + "备份完成后，想拿到 Root 你要做：\n"
                    + "\n"
                    + "· 前提：手机已有临时 root（没有会报错并停下）\n"
                    + "· 安装 KernelSU 或 KernelSU-Next 管理器\n"
                    + "· 点「安装」→「选择文件」\n"
                    + "    选中 " + RAW_FILE + "\n"
                    + "· 【重要】如果要求选择 KMI / 内核版本\n"
                    + "    必须选：android13-5.15\n"
                    + "    （本机内核 5.15.x，选错则重启后没有 root）\n"
                    + "· 生成补丁后，放到指定位置：\n"
                    + "     " + PATCH_FILE + "\n"
                    + "· 回到本 App 点「② 检查修补后的 init_boot」\n"
                    + "\n"
                    + "————————————————\n"
                    + "提醒：\n"
                    + "· 全程不需要解锁 Bootloader，也不需要 fastboot，\n"
                    + "  BL 保持锁定，走「写自定义 AVB 公钥进 devinfo」路线。\n"
                    + "· 备份目录要复制到手机之外（清 data 会删掉手机内文件）。";

    static final String FLASH_TEXT =
            "接下来会真正写入 8 个分区，请先读完：\n"
                    + "\n"
                    + "⚠ 刷入并重启后，本机将使用一把新的 AVB 签名密钥。\n"
                    + "  数据加密密钥与旧信任根绑定，首发换 key 会导致\n"
                    + "  开机进入 recovery，必须清空 data 才能进入系统。\n"
                    + "\n"
                    + "⚠ 清 data 会删除手机内部存储，包括\n"
                    + "   " + KEYS + "\n"
                    + "   " + SIGNED + "\n"
                    + "\n"
                    + "也就是说：私钥只留在手机里 = 没有备份。\n"
                    + "\n"
                    + "请现在就确认已复制到手机之外：\n"
                    + "   · 电脑 / 移动硬盘 / U 盘\n"
                    + "   · 网盘（iCloud、OneDrive、百度网盘…）\n"
                    + "   · 或另一台手机\n"
                    + "\n"
                    + "私钥丢失的后果：\n"
                    + "   · 以后无法再用同一把 key 签名任何镜像\n"
                    + "   · 无法做同 key 的增量刷写或回滚\n"
                    + "   · 只能换新 key，而换 key 又要再清一次 data\n"
                    + "\n"
                    + "过程中不要断电；任一分区回读校验失败会立即中止。\n"
                    + "倒计时结束后按钮才会变为可点。";

    // ------------------------------------------------------------ 调度

    void launch(int what) {
        if (busy) {
            log("正在执行，请等待…");
            return;
        }
        abort = false;
        busy = true;
        new Thread(new Job(this, what)).start();
    }

    private void execute(int what) throws Exception {
        switch (what) {
            case Click.BACKUP:
                if (!ask("① 备份原厂镜像 · 这一步会做什么", BACKUP_TEXT, "开始备份")) {
                    log("已取消，未做任何改动");
                    return;
                }
                if (!stepCheck()) return;
                clearMarkers(1);
                if (!stepBackup()) return;
                if (!stepExportRaw()) return;
                writeMarker("s1_ok", "raw_md5=" + Shell.md5File(RAW_FILE)
                        + "\ntime=" + now() + "\n");
                log("");
                log("✓ ① 完成 —— 可以点「② 检查修补后的 init_boot」");
                break;
            case Click.CHECK_PATCH:
                clearMarkers(2);
                if (!stepFindPatch()) return;
                writeMarker("s2_ok", "patch_md5=" + Shell.md5File(PATCH_FILE)
                        + "\ntime=" + now() + "\n");
                log("");
                log("✓ ② 完成 —— 可以点「③ 生成签名文件」");
                break;
            case Click.SIGN:
                if (!stepKey()) return;
                if (!stepFindPatch()) return;
                clearMarkers(3);
                if (!stepSign()) return;
                writeMarker("s3_ok", "fp=" + shortFp(key.pkmd())
                        + "\ntime=" + now() + "\n");
                remindBackupKeys();
                log("");
                log("✓ ③ 完成 —— 可以点「④ 全签名备份镜像」");
                break;
            case Click.BACKUP_SIGNED:
                if (!stepKey()) return;
                clearMarkers(4);
                if (!stepBackupSigned()) return;
                writeMarker("s4_ok", "dir=" + lastSignedBackupDir
                        + "\ntime=" + now() + "\n");
                log("");
                log("✓ ④ 完成 —— 可以点「⑤ 刷入（危险）」");
                break;
            case Click.FLASH:
                if (!stepKey()) return;
                clearMarkers(5);
                if (!stepFlash()) return;
                writeMarker("s5_ok", "time=" + now() + "\n");
                log("");
                log("✓ ⑤ 完成 —— 可以点「⑥ 重启」");
                break;
            case Click.REBOOT:
                ui.post(new AskReboot(this));
                break;
            default:
                break;
        }
    }

    // ------------------------------------------------------------ 步骤 1 检查

    private boolean stepCheck() throws Exception {
        log("========== 检查环境 ==========");
        String id = Shell.run("id").out;
        log("root: " + id.trim());
        if (!id.contains("uid=0")) {
            log("✗ 没有 root。请先取得临时 root（KernelSU 等）");
            return false;
        }
        slot = Shell.prop("ro.boot.slot_suffix");
        log("槽位: " + slot);
        if (!slot.equals("_a") && !slot.equals("_b")) {
            log("✗ 无法识别槽位: " + slot);
            return false;
        }
        log("机型: " + Shell.prop("ro.product.device") + " / " + Shell.prop("ro.vivo.oem.model"));
        log("当前 verified boot: " + Shell.prop("ro.boot.verifiedbootstate")
                + " / " + Shell.prop("ro.boot.vbmeta.device_state"));
        log("版本: " + Shell.prop("ro.build.version.release")
                + " / " + Shell.prop("ro.product.version"));
        String kval = Shell.run("uname -r").out.trim();
        if (kval.startsWith("5.15")) {
            log("内核: " + kval + "   → 修补时 KMI 选 android13-5.15");
        } else {
            log("内核: " + kval + "   ⚠ 不是 5.15.x，请核对 KMI 选择");
        }

        boolean ok = true;
        for (int i = 0; i < PART.length; i++) {
            String dev = node(PART[i]);
            long size = Shell.deviceSize(dev);
            if (size <= 0) {
                log("✗ 分区不存在: " + dev);
                ok = false;
                continue;
            }
            log(String.format("  %-14s %,12d B", PART[i], size));
        }
        Shell.run("mkdir -p " + BASE + " " + KEYS + " " + WORK + " " + SIGNED);
        log("✓ 检查完成");
        return ok;
    }

    String node(String base) {
        for (int i = 0; i < PART.length; i++) {
            if (PART[i].equals(base)) {
                return "/dev/block/by-name/" + (PART_SLOT[i] ? base + slot : base);
            }
        }
        return "/dev/block/by-name/" + base;
    }

    // ------------------------------------------------------------ 备份

    private boolean stepBackup() throws Exception {
        log("========== ① 备份原厂镜像 ==========");
        String dir = BASE + "/backup_"
                + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        Shell.run("mkdir -p " + dir);
        log("备份目录: " + dir);

        StringBuilder manifest = new StringBuilder("# 原厂镜像备份\n# 时间: " + now() + "\n");
        for (int i = 0; i < PART.length; i++) {
            if (abort) {
                log("✗ 已停止");
                return false;
            }
            String dev = node(PART[i]);
            String dst = dir + "/" + PART[i] + ".img";
            long size = Shell.deviceSize(dev);
            String tag = i == 0 ? "devinfo" : "链式分区";
            log("  备份 " + PART[i] + " [" + tag + "] (" + (size / 1048576) + " MB)…");
            if (!Shell.dumpToFile(dev, dst)) {
                log("✗ 备份失败: " + PART[i]);
                return false;
            }
            String md5 = Shell.md5File(dst);
            if (md5.isEmpty()) {
                log("✗ 备份校验失败: " + PART[i]);
                return false;
            }
            manifest.append(PART[i]).append(' ').append(PART[i]).append(".img ")
                    .append(md5).append('\n');
            log("  ✓ " + PART[i] + "  md5=" + md5);
        }
        writeText("backup_manifest.tmp", manifest.toString());
        Shell.run("cp -f " + cachePath("backup_manifest.tmp") + " '" + dir + "/manifest.txt'");
        log("✓ 备份完成：" + dir);
        log("⚠ 这个目录要复制到手机之外（清 data 会删掉它）");
        return true;
    }

    private boolean stepExportRaw() throws Exception {
        log("========== 导出 init_boot_raw ==========");
        String dev = node("init_boot");
        long size = Shell.deviceSize(dev);
        byte[] last = Shell.readBase64(dev, size - 4096, 1);
        if (last == null) {
            log("✗ 读取 footer 失败");
            return false;
        }
        long[] f = Avb.footer(last);
        if (f == null) {
            log("✗ init_boot 上没有 AVB footer");
            return false;
        }
        long contentSize = f[2];
        int blocks = (int) ((contentSize + 4095) / 4096);
        Shell.R r = Shell.run("dd if=" + dev + " of='" + RAW_FILE + "' bs=4096 count="
                + blocks + " 2>&1");
        if (!r.ok()) {
            log("✗ 导出失败: " + r.text());
            return false;
        }
        Shell.run("truncate -s " + contentSize + " '" + RAW_FILE + "'");
        long got = Shell.fileSize(RAW_FILE);
        if (got != contentSize) {
            log("✗ 导出大小不符: " + got + " != " + contentSize);
            return false;
        }
        log("✓ 已导出 " + RAW_FILE + "  (" + contentSize + " B)");
        log("");
        log("【下一步 · 需要你手动做一次】");
        log("1. 打开 KernelSU / KernelSU-Next 管理器");
        log("2. 点「安装」→「选择文件」→ 选 " + RAW_FILE);
        log("3. 如果让你选 KMI / 内核版本，必须选：android13-5.15");
        log("4. 生成补丁后，把它放到：" + PATCH_FILE);
        log("5. 回来点「② 检查修补后的 init_boot」");
        return true;
    }

    // ------------------------------------------------------------ ② 检查补丁

    private boolean stepFindPatch() throws Exception {
        log("========== ② 检查修补后的 init_boot ==========");
        log("指定位置: " + PATCH_FILE);

        long rawLen = Shell.fileSize(RAW_FILE);
        if (rawLen <= 0) {
            log("✗ 找不到 " + RAW_FILE);
            log("  请先执行「① 备份原厂镜像」");
            return false;
        }

        String src = PATCH_FILE;
        long len = Shell.fileSize(src);

        if (len <= 0) {
            long rawTime = Shell.fileTime(RAW_FILE);
            String out = Shell.run("ls -t /sdcard/Download/ 2>/dev/null").out;
            String[] names = out.split("\n");
            String pick = null;
            for (int i = 0; i < names.length; i++) {
                String n = names[i].trim();
                if (n.isEmpty()) continue;
                String low = n.toLowerCase(Locale.US);
                if (!low.endsWith(".img") || !low.contains("patched")) continue;
                long t = Shell.fileTime("/sdcard/Download/" + n);
                if (t > 0 && t < rawTime) {
                    log("  跳过（比 raw 旧，可能是上次的）: " + n);
                    continue;
                }
                pick = n;
                break;
            }
            if (pick == null) {
                log("✗ 指定位置和「下载」目录里都没有可用的补丁文件");
                log("");
                log("  请先用 KernelSU 管理器修补 " + RAW_FILE);
                log("  修补时 KMI 必须选 android13-5.15");
                log("  然后把生成的 img 放到：");
                log("     " + PATCH_FILE);
                return false;
            }
            String from = "/sdcard/Download/" + pick;
            log("在「下载」找到: " + pick);
            Shell.run("cp -f '" + from + "' '" + PATCH_FILE + "'");
            long copied = Shell.fileSize(PATCH_FILE);
            if (copied <= 0) {
                log("✗ 复制到指定位置失败");
                return false;
            }
            log("✓ 已复制到指定位置: " + PATCH_FILE + "  (" + copied + " B)");
            src = PATCH_FILE;
            len = copied;
        } else {
            log("✓ 使用指定位置的文件: " + PATCH_FILE + "  (" + len + " B)");
        }

        // --- 逐项检查 ---
        log("— 校验 —");
        if (len < 1048576) {
            log("✗ 文件太小（" + len + " B），不像是 init_boot 补丁");
            return false;
        }
        log("✓ 大小合理: " + len + " B（原始 raw " + rawLen + " B）");
        if (len <= rawLen) {
            log("✗ 补丁不比原始 raw 大，说明很可能没打上补丁");
            return false;
        }
        log("✓ 体积已增加 " + (len - rawLen) + " B（符合注入内核模块的特征）");

        String md5Raw = Shell.md5File(RAW_FILE);
        String md5Patch = Shell.md5File(src);
        if (md5Raw.equals(md5Patch)) {
            log("✗ 补丁与原始 raw 完全相同，说明没有打补丁");
            return false;
        }
        log("✓ 内容与原始 raw 不同");

        if (!Shell.copyIn(src, cacheFile("patch.img"))) {
            log("✗ 复制补丁文件失败");
            return false;
        }
        byte[] head = Shell.readBase64(cachePath("patch.img"), 0, 1);
        if (head == null) {
            log("✗ 读取补丁文件失败");
            return false;
        }
        String magic = new String(head, 0, 8, "US-ASCII");
        if (!magic.equals("ANDROID!")) {
            log("✗ 不是 Android boot 镜像（magic=" + magic + "）");
            return false;
        }
        log("✓ Boot 镜像头正常（ANDROID!）");

        log("");
        log("✓ 检查通过，可以进行「③ 生成签名文件」");
        return true;
    }

    // ------------------------------------------------------------ ③ 密钥 + 签名

    private boolean stepKey() throws Exception {
        log("========== 密钥 ==========");
        if (key != null) {
            log("已加载密钥，指纹 " + shortFp(key.pkmd()));
            return true;
        }
        Shell.run("mkdir -p " + KEYS);
        String pem = Shell.run("cat " + KEYS + "/avb_private.pem 2>/dev/null").out;
        if (pem.contains("PRIVATE KEY")) {
            key = AvbKey.fromPkcs8(pemDecode(pem));
            log("✓ 读取到已有密钥: " + KEYS + "/avb_private.pem");
        } else {
            log("生成 RSA-2048 密钥（几秒）…");
            key = AvbKey.generate();
            writeText("keys/avb_private.pem", toPem(key.pkcs8));
            log("✓ 新密钥已保存: " + KEYS + "/avb_private.pem");
        }
        byte[] pkmd = key.pkmd();
        saveBytes("keys/avb_pkmd.bin", pkmd);
        writeText("keys/key_info.txt",
                "AVB 签名密钥（PD2338 一键 Root 生成）\n"
                        + "生成时间: " + now() + "\n"
                        + "算法: RSA-2048 / SHA-256\n"
                        + "指纹(短): " + shortFp(pkmd) + "\n"
                        + "指纹(SHA-256): " + hex(sha256(pkmd)) + "\n\n"
                        + "⚠ 刷入并清 data 会删除手机内的这个目录。\n"
                        + "⚠ 必须复制到电脑/网盘/另一台设备，才算备份。\n");
        log("密钥指纹: " + shortFp(pkmd));
        return true;
    }

    private void remindBackupKeys() {
        String fp;
        try {
            fp = shortFp(key.pkmd());
        } catch (Exception e) {
            fp = "?";
        }
        ui.post(new ShowInfo(this, "⚠ 私钥已生成 · 必须先备份它",
                "这是整套方案的信任根，务必现在就备份：\n"
                        + "\n"
                        + "   " + KEYS + "/avb_private.pem\n"
                        + "   指纹 " + fp + "\n"
                        + "\n"
                        + "备份到手机之外：\n"
                        + "   · 电脑 / 移动硬盘 / U 盘\n"
                        + "   · 网盘（iCloud、OneDrive、百度网盘…）\n"
                        + "   · 或另一台手机\n"
                        + "\n"
                        + "为什么不能只留在手机里：\n"
                        + "   刷入后重启会要求清空 data，\n"
                        + "   手机内的 keys 目录会被一起删除。\n"
                        + "\n"
                        + "私钥丢失的后果：\n"
                        + "   · 以后无法再用同一把 key 签名任何镜像\n"
                        + "   · 无法做同 key 的增量刷写或回滚\n"
                        + "   · 只能换新 key，而换 key 又要再清一次 data\n"
                        + "\n"
                        + "下一步「④ 全签名备份镜像」会把\n"
                        + "keys + signed 打成一份备份，便于整体复制。"));
    }

    private boolean stepSign() throws Exception {
        log("========== ③ 生成签名文件 ==========");
        byte[] pkmd = key.pkmd();
        Shell.run("mkdir -p " + SIGNED);

        for (int i = 0; i < 2; i++) {
            String n = PART[i + 1];
            String dev = node(n);
            long size = Shell.deviceSize(dev);
            byte[] img = Shell.readBase64(dev, 0, (int) (size / 4096));
            if (img == null) {
                log("✗ 读取失败: " + n);
                return false;
            }
            img = Arrays.copyOf(img, (int) size);
            byte[] out = Avb.resign(img, key, null, n);
            Avb.verify(out, pkmd, n);
            if (!saveBytes("signed/" + n + ".img", out)) {
                log("✗ 写入失败: " + n);
                return false;
            }
            log("✓ " + n + " 已重签（" + out.length + " B）");
        }

        String[] big = {"boot", "vendor_boot", "dtbo", "recovery"};
        for (String n : big) {
            if (abort) {
                log("✗ 已停止");
                return false;
            }
            String dev = node(n);
            long size = Shell.deviceSize(dev);
            String dst = SIGNED + "/" + n + ".img";
            log("  处理 " + n + " (" + (size / 1048576) + " MB)…");
            if (!Shell.dumpToFile(dev, dst)) {
                log("✗ 复制失败: " + n);
                return false;
            }
            byte[] last = Shell.readBase64(dev, size - 4096, 1);
            long[] f = Avb.footer(last);
            if (f == null) {
                log("✗ " + n + " 没有 footer");
                return false;
            }
            long voff = f[0], vsize = f[1];
            byte[] blk = Shell.readBase64(dev, voff, 1);
            if (blk == null) {
                log("✗ 读取 vbmeta 失败: " + n);
                return false;
            }
            byte[] blob = Arrays.copyOf(blk, (int) vsize);
            byte[] newBlob = Avb.resignBlob(blob, key);
            Avb.verifyBlobSignature(newBlob, pkmd);
            if (!saveBytes("blob.tmp", newBlob)) {
                log("✗ 写 blob 失败");
                return false;
            }
            Shell.R r = Shell.run("dd if='" + cachePath("blob.tmp") + "' of='" + dst
                    + "' bs=4096 seek=" + (voff / 4096) + " conv=notrunc 2>&1");
            if (!r.ok()) {
                log("✗ 写回失败: " + n + " " + r.text());
                return false;
            }
            log("✓ " + n + " 已重签（vbmeta@0x" + Long.toHexString(voff) + "）");
        }

        {
            String dev = node("init_boot");
            long size = Shell.deviceSize(dev);
            byte[] last = Shell.readBase64(dev, size - 4096, 1);
            long[] f = Avb.footer(last);
            if (f == null) {
                log("✗ init_boot 没有 footer");
                return false;
            }
            long voff = f[0], vsize = f[1], contentSize = f[2];
            byte[] blk = Shell.readBase64(dev, voff, 1);
            byte[] blob = Arrays.copyOf(blk, (int) vsize);
            byte[] oldContent = Shell.readBase64(dev, 0, (int) ((contentSize + 4095) / 4096));
            if (oldContent == null) {
                log("✗ 读取 init_boot 内容失败");
                return false;
            }
            oldContent = Arrays.copyOf(oldContent, (int) contentSize);

            byte[] stock = new byte[(int) size];
            System.arraycopy(oldContent, 0, stock, 0, oldContent.length);
            System.arraycopy(blob, 0, stock, (int) voff, blob.length);
            int fo = stock.length - 64;
            stock[fo] = 'A';
            stock[fo + 1] = 'V';
            stock[fo + 2] = 'B';
            stock[fo + 3] = 'f';
            Avb.writeU32(stock, fo + 4, 1);
            Avb.writeU32(stock, fo + 8, 0);
            Avb.writeU64(stock, fo + 12, contentSize);
            Avb.writeU64(stock, fo + 20, voff);
            Avb.writeU64(stock, fo + 28, vsize);

            byte[] patched = readCache("patch.img");
            if (patched == null) {
                log("✗ 读不到补丁文件（先执行「② 检查修补后的 init_boot」）");
                return false;
            }
            log("  补丁 raw " + patched.length + " B → 重签…");
            byte[] out = Avb.resign(stock, key, patched, "init_boot");
            Avb.verify(out, pkmd, "init_boot");
            if (!saveBytes("signed/init_boot.img", out)) {
                log("✗ 写入失败: init_boot");
                return false;
            }
            log("✓ init_boot 已重签（新内容 " + patched.length + " B）");
        }

        {
            byte[] dev = Shell.readBase64(node("devinfo"), 0, 1);
            if (dev == null) {
                log("✗ 读不到 devinfo");
                return false;
            }
            dev = Arrays.copyOf(dev, 4096);
            dev[0x0D] = 0;
            dev[0x0E] = 0;
            Avb.writeU32(dev, 0x94, pkmd.length);
            System.arraycopy(pkmd, 0, dev, 0x98, pkmd.length);
            if (!saveBytes("signed/devinfo.img", dev)) {
                log("✗ 写入失败: devinfo");
                return false;
            }
            log("✓ devinfo 已写入公钥（is_unlocked=0）");
        }

        StringBuilder m = new StringBuilder("# <partition> <file> <md5>\n");
        for (int i = 0; i < PART.length; i++) {
            String md5 = Shell.md5File(SIGNED + "/" + PART[i] + ".img");
            m.append(PART[i]).append(' ').append(PART[i]).append(".img ").append(md5).append('\n');
            log("  " + PART[i] + "  " + md5);
        }
        writeText("manifest.tmp", m.toString());
        Shell.run("cp -f " + cachePath("manifest.tmp") + " '" + SIGNED + "/manifest.txt'");
        log("✓ 签名完成：" + SIGNED);
        log("⚠ 已弹出提醒：私钥必须先备份到手机之外");
        log("下一步：点「④ 全签名备份镜像」把 keys + signed 整体备份");
        return true;
    }

    // ------------------------------------------------------------ ④ 全签名备份镜像

    static final String BACKUP_README =
            "这是一份 AVB 全签名备份（PD2338 一键 Root）\n"
                    + "\n"
                    + "内容：\n"
                    + "  keys/                    私钥 + AVB 公钥 + 指纹信息\n"
                    + "  *.img                    8 个已签名镜像\n"
                    + "  manifest.txt             各镜像 MD5\n"
                    + "  init_boot_patched.img    KernelSU 修补后的 init_boot（如果有）\n"
                    + "\n"
                    + "用途：\n"
                    + "  1) 以后用同一把 key 重新刷入，不需要重新签名\n"
                    + "  2) 对系统做任何改动后，可以刷回这套镜像恢复 yellow 状态\n"
                    + "  3) 私钥在这里，换机/重装也能继续用同一信任根\n"
                    + "\n"
                    + "⚠ 必须把这个整个目录复制到手机之外：\n"
                    + "   电脑 / 移动硬盘 / U 盘 / 网盘 / 另一台手机\n"
                    + "   刷入后重启要清 data，手机内的内容会被全部删除。\n";

    private boolean stepBackupSigned() throws Exception {
        log("========== ④ 全签名备份镜像 ==========");

        long total = 0;
        for (int i = 0; i < PART.length; i++) {
            long sz = Shell.fileSize(SIGNED + "/" + PART[i] + ".img");
            if (sz <= 0) {
                log("✗ 缺少 " + SIGNED + "/" + PART[i] + ".img");
                log("  请先执行「③ 生成签名文件」");
                return false;
            }
            total += sz;
        }
        long patchedLen = Shell.fileSize(PATCH_FILE);
        if (patchedLen > 0) total += patchedLen;
        log(String.format("待备份约 %,d MB（8 个镜像%s）", total / 1048576,
                patchedLen > 0 ? " + 修补镜像" : ""));

        long freeKb = Shell.freeSpaceKb(BASE);
        if (freeKb > 0) {
            long freeMb = freeKb / 1024;
            long needMb = total / 1048576 + 64;
            log("剩余空间约 " + freeMb + " MB，需要约 " + needMb + " MB");
            if (freeMb < needMb) {
                log("✗ 空间不足，请清理后重试");
                return false;
            }
        }

        String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        String dir = BACKUP_SIGNED_PREFIX + ts;
        lastSignedBackupDir = dir;
        Shell.run("mkdir -p '" + dir + "'");
        log("目标目录: " + dir);

        log("  复制 signed/ …");
        Shell.R r1 = Shell.run("cp -rf '" + SIGNED + "/.' '" + dir + "/' 2>&1");
        if (!r1.ok()) {
            log("✗ 复制 signed 失败: " + r1.text());
            return false;
        }
        log("  复制 keys/ …");
        Shell.R r2 = Shell.run("cp -rf '" + KEYS + "' '" + dir + "/keys' 2>&1");
        if (!r2.ok()) {
            log("✗ 复制 keys 失败: " + r2.text());
            return false;
        }
        if (patchedLen > 0) {
            log("  复制 init_boot_patched.img …");
            Shell.run("cp -f '" + PATCH_FILE + "' '" + dir + "/init_boot_patched.img' 2>&1");
        }
        writeText("backup_readme.tmp", BACKUP_README);
        Shell.run("cp -f " + cachePath("backup_readme.tmp") + " '" + dir + "/README.txt'");

        log("— 校验 —");
        boolean ok = true;
        for (int i = 0; i < PART.length; i++) {
            String a = Shell.md5File(SIGNED + "/" + PART[i] + ".img");
            String b = Shell.md5File(dir + "/" + PART[i] + ".img");
            if (a.isEmpty() || !a.equals(b)) {
                log("✗ " + PART[i] + " 校验失败");
                ok = false;
            }
        }
        String ka = Shell.md5File(KEYS + "/avb_private.pem");
        String kb = Shell.md5File(dir + "/keys/avb_private.pem");
        if (ka.isEmpty() || !ka.equals(kb)) {
            log("✗ 私钥校验失败");
            ok = false;
        }
        if (!ok) {
            log("✗ 备份校验未通过");
            return false;
        }
        log("✓ 8 个签名镜像 + 私钥 + manifest 校验一致");
        log("✓ 备份完成：" + dir);

        String fp;
        try {
            fp = shortFp(key.pkmd());
        } catch (Exception e) {
            fp = "?";
        }
        ui.post(new ShowInfo(this, "④ 全签名备份已生成 · 请复制到手机之外",
                "备份目录：\n"
                        + "   " + dir + "\n"
                        + "\n"
                        + "里面包含：\n"
                        + "   keys/                  私钥（指纹 " + fp + "）\n"
                        + "   *.img                  8 个已签名镜像\n"
                        + "   manifest.txt           各镜像 MD5\n"
                        + "   init_boot_patched.img  修补后的 init_boot\n"
                        + "   README.txt             说明\n"
                        + "\n"
                        + "⚠ 现在就把这个目录复制到手机之外：\n"
                        + "   · 电脑 / 移动硬盘 / U 盘\n"
                        + "   · 网盘（iCloud、OneDrive、百度网盘…）\n"
                        + "   · 或另一台手机\n"
                        + "\n"
                        + "为什么必须复制出去：\n"
                        + "   刷入后重启会要求清空 data，\n"
                        + "   手机内这部分内容会被一起删除。\n"
                        + "   私钥丢了就无法再用同一把 key 签名镜像。\n"
                        + "\n"
                        + "确认复制完成后，再进行「⑤ 刷入」。"));
        return true;
    }

    // ------------------------------------------------------------ ⑤ 刷入

    private boolean stepFlash() throws Exception {
        log("========== ⑤ 刷入 ==========");
        Shell.run("mkdir -p " + SIGNED);

        for (int i = 0; i < PART.length; i++) {
            String n = PART[i];
            String file = SIGNED + "/" + n + ".img";
            long fsize = Shell.fileSize(file);
            long dsize = Shell.deviceSize(node(n));
            if (fsize <= 0) {
                log("✗ 缺少镜像: " + file + "（先执行「③ 生成签名文件」）");
                return false;
            }
            if (fsize != dsize) {
                log("✗ 大小不符: " + n + " 文件 " + fsize + " / 分区 " + dsize);
                return false;
            }
        }
        log("✓ 8 个镜像齐全且大小匹配");

        if (Shell.run("ls -d " + BACKUP_SIGNED_PREFIX + "* 2>/dev/null").out.trim().isEmpty()) {
            log("⚠ 还没做「④ 全签名备份镜像」——建议先做，否则清 data 后");
            log("  这套已签名镜像和私钥就只剩手机里这一份了。");
        }

        if (!ask("⑤ 刷入 · 危险性确认", FLASH_TEXT, "我已备份，开始刷入")) {
            log("✗ 已取消，未写入任何分区");
            return false;
        }
        log("✓ 用户已确认，开始写入");

        for (int i = 0; i < PART.length; i++) {
            if (abort) {
                log("✗ 已停止");
                return false;
            }
            String n = PART[i];
            String dev = node(n);
            String file = SIGNED + "/" + n + ".img";
            long fsize = Shell.fileSize(file);
            log("→ 写入 " + n + " (" + (fsize / 1048576) + " MB)");
            Shell.run("blockdev --setrw " + dev);
            Shell.R r = Shell.run("dd if='" + file + "' of=" + dev + " bs=1M conv=notrunc 2>&1");
            Shell.run("sync");
            Shell.run("blockdev --setro " + dev);
            if (!r.ok()) {
                log("✗ 写入失败: " + n + " " + r.text());
                return false;
            }
            String fm = Shell.md5File(file);
            String dm = Shell.md5Device(dev, fsize);
            if (fm.isEmpty() || !fm.equals(dm)) {
                log("✗ 回读不一致: " + n + "\n   文件 " + fm + "\n   分区 " + dm);
                log("✗ 已中止，请勿重启；可重新刷或从备份恢复");
                return false;
            }
            log("  ✓ 回读一致 " + n);
        }
        log("✓ 全部写入并校验通过");
        log("");
        log("【下一步】点「⑥ 重启」");
        log("⚠ 重启后会要求清 data（首次换 key），手机内的 keys/ 会被删除。");
        log("⚠ 确认私钥已在手机之外有副本后再重启。");
        return true;
    }

    // ------------------------------------------------------------ 工具

    File cacheFile(String name) {
        return new File(getCacheDir(), name);
    }

    String cachePath(String name) {
        return cacheFile(name).getAbsolutePath();
    }

    boolean saveBytes(String relPath, byte[] data) {
        try {
            File tmp = cacheFile("out.tmp");
            FileOutputStream fos = new FileOutputStream(tmp);
            fos.write(data);
            fos.close();
            String dst = BASE + "/" + relPath;
            return Shell.copyOut(tmp, dst) && Shell.fileSize(dst) == data.length;
        } catch (Exception e) {
            log("保存失败: " + e);
            return false;
        }
    }

    void writeText(String relPath, String text) {
        try {
            saveBytes(relPath, text.getBytes("UTF-8"));
        } catch (Exception e) {
            log("写文本失败: " + e);
        }
    }

    byte[] readCache(String name) {
        try {
            File f = cacheFile(name);
            byte[] b = new byte[(int) f.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            int off = 0;
            while (off < b.length) {
                int n = in.read(b, off, b.length - off);
                if (n <= 0) break;
                off += n;
            }
            in.close();
            return b;
        } catch (Exception e) {
            return null;
        }
    }

    static String toPem(byte[] der) {
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PRIVATE KEY-----\n");
        return sb.toString();
    }

    static byte[] pemDecode(String pem) {
        StringBuilder sb = new StringBuilder();
        String[] lines = pem.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].startsWith("-----")) continue;
            sb.append(lines[i].trim());
        }
        return Base64.getDecoder().decode(sb.toString());
    }

    static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < b.length; i++) sb.append(String.format("%02x", b[i]));
        return sb.toString();
    }

    static String shortFp(byte[] pkmd) {
        try {
            return hex(sha256(pkmd)).substring(0, 12);
        } catch (Exception e) {
            return "????????????";
        }
    }

    static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    void log(final String s) {
        ui.post(new LogPost(this, s));
    }
}
