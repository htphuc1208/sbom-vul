import de.upb.sse.jnorm.core.config.ProcessingConfig;
import de.upb.sse.jnorm.core.processing.JNormRunner;
import de.upb.sse.jnorm.core.stats.DefaultStatisticsCollector;
import de.upb.sse.jnorm.unqualifier.JavaClassTypeInterceptor;
import sootup.core.util.printer.JimplePrinter;
import sootup.java.core.JavaSootClass;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Single-pass unqualified jNorm benchmark harness producing BOTH class-level and method-level
 * normalized Jimple hashes, supporting --mode default (-o -n) and --mode aggressive (-o -n -a).
 *
 * Unlike JNormDump (which prints twice: qualified + unqualified), JNormBench prints each class
 * ONCE under JavaClassTypeInterceptor so jNorm runs at its fastest fair speed.
 *
 * Usage:
 *   java -cp jnorm-core.jar:jnorm-unqualifier.jar:. JNormBench \
 *        --mode default|aggressive --out <dir> [--no-write] <jar1> [jar2 ...]
 */
public class JNormBench {
    static final Pattern CLASS_CONST = Pattern.compile("\"(\\[*)L(?:[\\w$]+/)+([\\w$]+);\"");
    static final Pattern METHOD_SIG = Pattern.compile("([\\w$<>]+)\\(([^)]*)\\)");

    public static void main(String[] args) throws Exception {
        boolean aggressive = false;
        boolean writeFiles = true;
        Path outDir = null;
        List<Path> jars = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--mode":
                    String m = args[++i];
                    if ("aggressive".equals(m)) aggressive = true;
                    else if ("default".equals(m)) aggressive = false;
                    else throw new IllegalArgumentException("Unknown mode: " + m);
                    break;
                case "--out":
                    outDir = Path.of(args[++i]);
                    break;
                case "--no-write":
                    writeFiles = false;
                    break;
                default:
                    jars.add(Path.of(args[i]));
            }
        }
        if (writeFiles && outDir == null) {
            throw new IllegalArgumentException("--out is required unless --no-write is set");
        }
        if (outDir != null) {
            Files.createDirectories(outDir);
        }

        JavaClassTypeInterceptor unqualifier = new JavaClassTypeInterceptor();
        ProcessingConfig cfg = ProcessingConfig.builder()
                .applyOptimizations(true)
                .applyNormalization(true)
                .applyAggressiveNormalization(aggressive)
                .build();

        long totalT0 = System.nanoTime();
        for (int ji = 0; ji < jars.size(); ji++) {
            Path jar = jars.get(ji);
            long t0 = System.nanoTime();

            Set<String> expected = new HashSet<>();
            try (JarFile jf = new JarFile(jar.toFile())) {
                jf.stream().map(JarEntry::getName)
                        .filter(n -> n.endsWith(".class") && !n.startsWith("META-INF/")
                                && !n.endsWith("package-info.class") && !n.endsWith("module-info.class"))
                        .forEach(n -> expected.add(n.substring(0, n.length() - 6)));
            }

            List<String> classRows = new ArrayList<>();
            List<String> methodRows = new ArrayList<>();
            List<String> failed = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            int okClasses = 0;
            int okMethods = 0;

            Iterator<JavaSootClass> it = null;
            try {
                it = new JNormRunner(cfg, new DefaultStatisticsCollector()).process(jar).iterator();
            } catch (Throwable t) {
                System.err.println("JAR_FAIL " + jar + " " + t);
            }

            if (it != null) {
                List<JavaSootClass> loaded = new ArrayList<>();
                List<String> loadedNames = new ArrayList<>();
                List<String> loadedSimples = new ArrayList<>();
                while (!seen.containsAll(expected)) {
                    JavaSootClass c;
                    try {
                        if (!it.hasNext()) break;
                        c = it.next();
                    } catch (Throwable t) {
                        System.err.println("FAILNEXT " + jar.getFileName() + " " + t);
                        break;
                    }
                    String name = internalName(c);
                    seen.add(name);
                    if (name.endsWith("package-info") || name.endsWith("module-info") || name.startsWith("META-INF")) {
                        continue;
                    }
                    // Materialize & normalize method bodies BEFORE unqualifier intercepts type names
                    try {
                        for (var m : c.getMethods()) {
                            if (m.hasBody()) m.getBody();
                        }
                        loaded.add(c);
                        loadedNames.add(name);
                        loadedSimples.add(c.getType().getClassName());
                    } catch (Throwable t) {
                        failed.add(name);
                    }
                }

                // Single-pass print & hash under unqualifier
                int[] counters = new int[2]; // [okClasses, okMethods]
                unqualifier.intercept(() -> {
                    for (int li = 0; li < loaded.size(); li++) {
                        JavaSootClass c = loaded.get(li);
                        String name = loadedNames.get(li);
                        String simple = loadedSimples.get(li);
                        try {
                            String rawTxt = unqualifyClassConstants(print(c));
                            List<String> members = extractMembers(rawTxt);
                            String canon = rebuildCanonical(rawTxt, members);
                            String chash = hash(canon);
                            classRows.add(name + "\t" + simple + "\t" + chash);
                            counters[0]++;

                            // Extract method hashes from the same member blocks
                            Map<String, Integer> dupCount = new LinkedHashMap<>();
                            for (String blk : members) {
                                if (!blk.contains("\n    {\n")) continue;
                                int nl = blk.indexOf('\n');
                                String header = (nl > 0 ? blk.substring(0, nl) : blk).trim();
                                // Skip synthetic/bridge methods for parity with bytecode.py
                                if (header.contains(" synthetic ") || header.contains(" bridge ")) continue;
                                Matcher mat = METHOD_SIG.matcher(header);
                                if (!mat.find()) continue;
                                String mname = mat.group(1);
                                if (mname.startsWith("access$") || mname.startsWith("class$")) continue;
                                String params = mat.group(2).replace(" ", "");
                                String sigKey = mname + "(" + params + ")";
                                // Disambiguate rare return-type overloads deterministically
                                int occ = dupCount.getOrDefault(sigKey, 0);
                                dupCount.put(sigKey, occ + 1);
                                String uniqueSig = occ == 0 ? sigKey : (sigKey + "#" + occ);
                                methodRows.add(name + "\t" + mname + "\t" + uniqueSig + "\t" + hash(blk));
                                counters[1]++;
                            }
                        } catch (Throwable t) {
                            failed.add(name);
                            System.err.println("FAILPRINT " + name + " " + t);
                        }
                    }
                });
                okClasses = counters[0];
                okMethods = counters[1];
            }

            for (String name : expected) {
                if (!seen.contains(name)) failed.add(name);
            }
            for (String name : failed) {
                String simple = name.substring(name.lastIndexOf('/') + 1);
                classRows.add(name + "\t" + simple + "\tFAIL");
            }

            if (writeFiles) {
                String stem = jar.getParent().getFileName().toString() + "__" + jar.getFileName().toString();
                try (PrintWriter cw = new PrintWriter(Files.newBufferedWriter(outDir.resolve(stem + ".classes.tsv")))) {
                    for (String r : classRows) cw.println(r);
                }
                try (PrintWriter mw = new PrintWriter(Files.newBufferedWriter(outDir.resolve(stem + ".methods.tsv")))) {
                    for (String r : methodRows) mw.println(r);
                }
            }

            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            System.out.printf("BENCH_JAR\t%s\t%d\t%d\t%d\t%.2f%n",
                    jar.toString(), okClasses, failed.size(), okMethods, ms);
        }
        double totalMs = (System.nanoTime() - totalT0) / 1_000_000.0;
        long peakRssKb = readVmHwmKb();
        System.out.printf("BENCH_TOTAL\t%d\t%.2f\t%d%n", jars.size(), totalMs, peakRssKb);
    }

    static long readVmHwmKb() {
        try {
            for (String line : Files.readAllLines(Path.of("/proc/self/status"))) {
                if (line.startsWith("VmHWM:")) {
                    String[] parts = line.trim().split("\\s+");
                    if (parts.length >= 2) return Long.parseLong(parts[1]);
                }
            }
        } catch (Throwable ignored) {
        }
        return -1L;
    }

    static String internalName(JavaSootClass c) {
        return c.getType().getFullyQualifiedName().replace('.', '/');
    }

    static String print(JavaSootClass c) {
        StringWriter sw = new StringWriter();
        try (PrintWriter pw = new PrintWriter(sw)) {
            new JimplePrinter(JimplePrinter.Option.Deterministic).printTo(c, pw);
        }
        return sw.toString();
    }

    static List<String> extractMembers(String txt) {
        String[] lines = txt.split("\n", -1);
        int open = -1, close = -1;
        for (int i = 0; i < lines.length; i++) {
            if (open < 0 && lines[i].equals("{")) open = i;
            if (lines[i].equals("}")) close = i;
        }
        List<String> members = new ArrayList<>();
        if (open < 0 || close < open) return members;
        StringBuilder cur = new StringBuilder();
        int depth = 0;
        for (int i = open + 1; i < close; i++) {
            String l = lines[i];
            if (l.isBlank() && depth == 0) {
                if (cur.length() > 0) { members.add(cur.toString()); cur.setLength(0); }
                continue;
            }
            cur.append(l).append('\n');
            if (l.equals("    {")) depth++;
            else if (l.equals("    }")) {
                depth--;
                if (depth == 0) { members.add(cur.toString()); cur.setLength(0); }
            } else if (depth == 0 && l.endsWith(";")) {
                members.add(cur.toString()); cur.setLength(0);
            }
        }
        if (cur.length() > 0) members.add(cur.toString());
        Collections.sort(members);
        return members;
    }

    static String rebuildCanonical(String txt, List<String> sortedMembers) {
        String[] lines = txt.split("\n", -1);
        int open = -1;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].equals("{")) { open = i; break; }
        }
        if (open < 0) return txt;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i <= open; i++) out.append(lines[i]).append('\n');
        for (String m : sortedMembers) out.append(m);
        return out.append("}\n").toString();
    }

    static String unqualifyClassConstants(String txt) {
        return CLASS_CONST.matcher(txt).replaceAll("\"$1L$2;\"");
    }

    static String hash(String s) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        long v = 0;
        for (int k = 0; k < 8; k++) v = (v << 8) | (d[k] & 0xff);
        return Long.toString(v);
    }
}
