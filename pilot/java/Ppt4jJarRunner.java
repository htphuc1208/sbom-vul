package ppt4j;

import ppt4j.analysis.patch.PatchAnalyzer;
import ppt4j.database.Vulnerability;
import ppt4j.factory.DatabaseFactory;
import ppt4j.factory.ExtractorFactory;
import ppt4j.util.PropertyUtils;
import ppt4j.util.ResourceUtils;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Headless benchmark harness invoking unmodified PPT4J (ICSE 2024) PatchAnalyzer
 * against any custom JAR file for a Vul4J database ID (using PPT4J's bundled db.bin
 * serialized AST features and diffs).
 *
 * Invocation (from pilot/work/tools/ppt4j):
 *   java -javaagent:lib/aspectjweaver-1.9.19.jar \
 *        -Xss2m --add-opens java.base/java.lang=ALL-UNNAMED \
 *        --add-opens java.base/java.lang.reflect=ALL-UNNAMED \
 *        -cp <target.jar>:framework/target/classes:lib/* \
 *        ppt4j.Ppt4jJarRunner <dbId> <target.jar>
 */
public final class Ppt4jJarRunner {

    private static long readVmHwmKb() {
        try {
            List<String> lines = Files.readAllLines(Path.of("/proc/self/status"));
            for (String line : lines) {
                if (line.startsWith("VmHWM:")) {
                    String[] parts = line.trim().split("\\s+");
                    if (parts.length >= 2) {
                        return Long.parseLong(parts[1]);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return -1L;
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: ppt4j.Ppt4jJarRunner <dbId> <jarPath>");
            System.exit(2);
        }
        int dbId = Integer.parseInt(args[0]);
        String jarPath = args[1];
        long t0 = System.nanoTime();
        String cveId = "UNKNOWN";
        try {
            PropertyUtils.load(ResourceUtils.readProperties());
            PropertyUtils.init();

            Vulnerability vuln = DatabaseFactory.getByDatabaseId(dbId);
            cveId = vuln.getCVEId();
            ExtractorFactory factory = ExtractorFactory.get("", "", jarPath);
            factory.setVuln(vuln);

            PatchAnalyzer pa = new PatchAnalyzer(vuln, factory);
            boolean patched = pa.analyze();

            Field fFound = PatchAnalyzer.class.getDeclaredField("found");
            Field fTotal = PatchAnalyzer.class.getDeclaredField("total");
            fFound.setAccessible(true);
            fTotal.setAccessible(true);
            int found = fFound.getInt(pa);
            int total = fTotal.getInt(pa);
            double ratio = (total == 0) ? Double.NaN : ((double) found / (double) total);
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            String verdict = (total == 0) ? "in_triage" : (patched ? "not_affected" : "affected");
            System.out.printf(
                    "PPT4J_RESULT\t%d\t%s\t%d\t%d\t%.6f\t%s\t%.2f\t%d\tOK%n",
                    dbId, cveId, found, total, ratio, verdict, ms, readVmHwmKb()
            );
        } catch (Throwable t) {
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            String msg = (t.getClass().getSimpleName() + ": " + String.valueOf(t.getMessage()))
                    .replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
            System.out.printf(
                    "PPT4J_RESULT\t%d\t%s\t0\t0\tNaN\terror\t%.2f\t%d\t%s%n",
                    dbId, cveId, ms, readVmHwmKb(), msg
            );
        }
    }
}
