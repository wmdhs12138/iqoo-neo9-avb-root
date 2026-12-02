import com.local.avbflash.Avb;
import com.local.avbflash.AvbKey;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * 模拟 App 内的文件式流程（不整块载入大镜像）：
 *  - vbmeta / vbmeta_system：整块读入重签
 *  - boot / vendor_boot / dtbo / recovery：只读 footer + vbmeta 块，重签后写回原偏移
 *  - init_boot：用 footer/vbmeta/内容重建 stock，再替换内容重签
 * 并验证：文件式结果 == 整镜像式结果（逐字节）。
 */
public class AppPathTest {

    static String BASE = ".\\signed\\PD2338B_A_14.0.17.2.W10.V000L1\\";

    public static void main(String[] args) throws Exception {
        AvbKey key = loadPem(BASE + "avb-plaintext.pem");
        byte[] pkmd = key.pkmd();
        AvbKey fresh = AvbKey.generate();
        byte[] freshPkmd = fresh.pkmd();
        boolean allOk = true;

        // ---- 1. 大分区：blob-only 重签 vs 整镜像重签，结果必须一致
        for (String n : new String[]{"boot", "dtbo"}) {
            File f = new File(BASE + n + ".img");
            byte[] img = Files.readAllBytes(f.toPath());
            long[] ft = Avb.footer(img);
            long voff = ft[0], vsize = ft[1];

            byte[] blob = Arrays.copyOfRange(img, (int) voff, (int) (voff + vsize));
            byte[] newBlob = Avb.resignBlob(blob, fresh);
            Avb.verifyBlobSignature(newBlob, freshPkmd);

            byte[] viaBlob = img.clone();
            System.arraycopy(newBlob, 0, viaBlob, (int) voff, newBlob.length);

            byte[] viaFull = Avb.resign(img, fresh, null, n);
            boolean same = Arrays.equals(viaBlob, viaFull);
            allOk &= same;
            System.out.printf("%-12s blob路径==整镜像路径: %s%n", n, same);
            Avb.verify(viaBlob, freshPkmd, n);
        }

        // ---- 2. init_boot：重建 stock 是否与原文件逐字节相同
        {
            byte[] img = Files.readAllBytes(new File(BASE + "init_boot.img").toPath());
            long[] ft = Avb.footer(img);
            long voff = ft[0], vsize = ft[1], cs = ft[2];
            byte[] blob = Arrays.copyOfRange(img, (int) voff, (int) (voff + vsize));
            byte[] content = Arrays.copyOfRange(img, 0, (int) cs);

            byte[] rebuilt = new byte[img.length];
            System.arraycopy(content, 0, rebuilt, 0, content.length);
            System.arraycopy(blob, 0, rebuilt, (int) voff, blob.length);
            int fo = rebuilt.length - 64;
            rebuilt[fo] = 'A'; rebuilt[fo+1] = 'V'; rebuilt[fo+2] = 'B'; rebuilt[fo+3] = 'f';
            Avb.writeU32(rebuilt, fo + 4, 1);
            Avb.writeU32(rebuilt, fo + 8, 0);
            Avb.writeU64(rebuilt, fo + 12, cs);
            Avb.writeU64(rebuilt, fo + 20, voff);
            Avb.writeU64(rebuilt, fo + 28, vsize);
            boolean same = Arrays.equals(rebuilt, img);
            allOk &= same;
            System.out.println("init_boot 重建与原文件一致: " + same);

            byte[] patched = Files.readAllBytes(new File(".\\analysis\\init_boot_patched.img").toPath());
            byte[] out1 = Avb.resign(rebuilt, key, patched, "init_boot");
            byte[] out2 = Avb.resign(img, key, patched, "init_boot");
            boolean same2 = Arrays.equals(out1, out2);
            allOk &= same2;
            System.out.println("init_boot 重建版重签 == 原文件重签: " + same2);
            System.out.println("md5 = " + md5(out1) + "  期望 1ce093ee9ff30b93fe319f41b7ff43dc");
        }

        // ---- 3. 新 key 全链输出（供 avbroot 验收）
        File out = new File(".\\apk\\testout2");
        out.mkdirs();
        Files.write(new File(out, "avb_pkmd.bin").toPath(), freshPkmd);
        for (String n : new String[]{"vbmeta", "vbmeta_system", "boot", "init_boot", "vendor_boot", "dtbo", "recovery"}) {
            byte[] img = Files.readAllBytes(new File(BASE + n + ".img").toPath());
            byte[] content = n.equals("init_boot")
                    ? Files.readAllBytes(new File(".\\analysis\\init_boot_patched.img").toPath())
                    : null;
            Files.write(new File(out, n + ".img").toPath(), Avb.resign(img, fresh, content, n));
        }
        System.out.println("\n输出: " + out.getAbsolutePath());
        System.out.println("总结果: " + (allOk ? "全部通过 ✔" : "存在失败 ✘"));
    }

    static AvbKey loadPem(String path) throws Exception {
        String s = new String(Files.readAllBytes(new File(path).toPath()), "UTF-8");
        StringBuilder sb = new StringBuilder();
        for (String line : s.split("\\R")) {
            if (line.startsWith("-----")) continue;
            sb.append(line.trim());
        }
        return AvbKey.fromPkcs8(Base64.getDecoder().decode(sb.toString()));
    }

    static String md5(byte[] b) throws Exception {
        byte[] d = MessageDigest.getInstance("MD5").digest(b);
        StringBuilder sb = new StringBuilder();
        for (byte x : d) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
