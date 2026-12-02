import com.local.avbflash.Avb;
import com.local.avbflash.AvbKey;

import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * PC 端验证：证明 Java 实现的 AVB 重签与 avbroot/avbtool 完全一致。
 *
 * 1) 幂等性：用原 key 重签已签名镜像，输出必须逐字节相同
 * 2) 复现：用原 key + 已补丁的 init_boot raw 重新打包，md5 必须等于实机刷入的那份
 * 3) 新 key：全部重签后交给 avbroot avb verify 验收
 */
public class AvbTest {

    static String ROOT = ".";

    public static void main(String[] args) throws Exception {
        String base = ROOT + "\\signed\\PD2338B_A_14.0.17.2.W10.V000L1\\";
        String pem = base + "avb-plaintext.pem";

        AvbKey key = loadPem(pem);
        System.out.println("key bits = " + key.bits() + ", pkmd len = " + key.pkmd().length);
        byte[] origPkmd = Files.readAllBytes(new File(base + "avb_pkmd.bin").toPath());
        System.out.println("pkmd 与 avb_pkmd.bin 一致: " + Arrays.equals(origPkmd, key.pkmd()));

        String[] names = {"vbmeta", "vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"};
        System.out.println("\n=== 1) 幂等性重签（同 key） ===");
        boolean allOk = true;
        for (String n : names) {
            byte[] img = Files.readAllBytes(new File(base + n + ".img").toPath());
            byte[] out = Avb.resign(img, key, null, n);
            boolean same = Arrays.equals(img, out);
            allOk &= same;
            System.out.printf("  %-14s size=%,12d identical=%s%n", n, img.length, same);
            if (!same) {
                for (int i = 0; i < img.length; i++) {
                    if (img[i] != out[i]) {
                        System.out.println("     first diff at 0x" + Integer.toHexString(i));
                        break;
                    }
                }
            }
            Avb.verify(out, key.pkmd(), n);
        }
        System.out.println("幂等性总结果: " + (allOk ? "全部一致 ✔" : "存在差异 ✘"));

        System.out.println("\n=== 2) 用已补丁 raw 重新打包 init_boot ===");
        byte[] stockInit = Files.readAllBytes(new File(base + "init_boot.img").toPath());
        byte[] patchedRaw = Files.readAllBytes(new File(ROOT + "\\analysis\\init_boot_patched.img").toPath());
        System.out.println("  patched raw size = " + patchedRaw.length);
        byte[] rebuilt = Avb.resign(stockInit, key, patchedRaw, "init_boot");
        String md5 = md5(rebuilt);
        System.out.println("  重打包 md5 = " + md5);
        System.out.println("  期望      = 1ce093ee9ff30b93fe319f41b7ff43dc");
        System.out.println("  匹配: " + md5.equals("1ce093ee9ff30b93fe319f41b7ff43dc"));
        Avb.verify(rebuilt, key.pkmd(), "init_boot");

        System.out.println("\n=== 3) 生成新 key 并全链重签 ===");
        AvbKey fresh = AvbKey.generate();
        byte[] freshPkmd = fresh.pkmd();
        System.out.println("  新 key pkmd sha256 = " + hex(sha256(freshPkmd)).substring(0, 32) + "…");

        File outDir = new File(ROOT + "\\apk\\testout");
        outDir.mkdirs();
        Files.write(new File(outDir, "avb_pkmd.bin").toPath(), freshPkmd);

        for (String n : names) {
            byte[] img = Files.readAllBytes(new File(base + n + ".img").toPath());
            byte[] src = img;
            byte[] content = null;
            if (n.equals("init_boot")) {
                content = patchedRaw;
            }
            byte[] out = Avb.resign(src, fresh, content, n);
            Files.write(new File(outDir, n + ".img").toPath(), out);
            Avb.verify(out, freshPkmd, n);
            System.out.printf("  %-14s -> %s  md5=%s%n", n, out.length, md5(out));
        }
        System.out.println("\n输出目录: " + outDir.getAbsolutePath());
        System.out.println("请运行: avbroot avb verify -i testout\\vbmeta.img -p testout\\avb_pkmd.bin  (在该目录内)");
    }

    // ---------------------------------------------------------------- utils

    static AvbKey loadPem(String path) throws Exception {
        String s = new String(Files.readAllBytes(new File(path).toPath()), "UTF-8");
        StringBuilder sb = new StringBuilder();
        for (String line : s.split("\\R")) {
            if (line.startsWith("-----")) continue;
            sb.append(line.trim());
        }
        byte[] der = Base64.getDecoder().decode(sb.toString());
        return AvbKey.fromPkcs8(der);
    }

    static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    static String md5(byte[] b) throws Exception {
        byte[] d = MessageDigest.getInstance("MD5").digest(b);
        StringBuilder sb = new StringBuilder();
        for (byte x : d) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
