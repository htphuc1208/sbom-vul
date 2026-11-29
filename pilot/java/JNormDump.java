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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * jNorm counterpart of HashDump: normalizes every class of each JAR with jNorm (optimizations +
 * normalizations + aggressive normalizations, i.e. CLI flags -o -n -a), prints the normalized Jimple
 * deterministically and hashes it. The "unqualified" hash prints the same normalized class while jNorm's
 * own JavaClassTypeInterceptor (jnorm-unqualifier) replaces every fully-qualified type name by its simple
 * name, the jNorm analogue of Unshade's UnqualifyingRemapper.
 *
 * A class whose normalization or printing throws is written as FAIL (the jNorm CLI aborts the whole run
 * on the first such class; we keep going and report the failure rate instead).
 *
 * Usage: java -cp jnorm-core.jar:jnorm-unqualifier.jar:. JNormDump out_dir jar1 jar2 ...
 * Output: out_dir/<jar name>.tsv with columns class, simple_class, qualified_hash, unqualified_hash
 */
public class JNormDump {
    static final boolean TRACE = System.getenv("JNORM_TRACE") != null;
    static final String TEXT_DIR = System.getenv("JNORM_TEXT"); // optional: dump unqualified Jimple for debugging

    public static void main(String[] args) throws Exception {
        Path outDir = Path.of(args[0]);
        Files.createDirectories(outDir);
        JavaClassTypeInterceptor unqualifier = new JavaClassTypeInterceptor();
        ProcessingConfig cfg = ProcessingConfig.builder()
                .applyOptimizations(true).applyNormalization(true).applyAggressiveNormalization(true).build();

        for (int i = 1; i < args.length; i++) {
            Path jar = Path.of(args[i]);
            Path out = outDir.resolve(jar.getFileName().toString() + ".tsv");
            if (Files.exists(out) && Files.getLastModifiedTime(out).compareTo(Files.getLastModifiedTime(jar)) > 0) {
                continue; // cached
            }
            long t0 = System.currentTimeMillis();
            // pass 1: consume jNorm's lazy stream class by class (class normalizers run inside the stream),
            // print + hash qualified Jimple; bodies are memoized, so pass 2 only re-prints
            Map<JavaSootClass, String> qualified = new LinkedHashMap<>();
            List<String> failed = new ArrayList<>();
            java.util.Iterator<JavaSootClass> it;
            try {
                it = new JNormRunner(cfg, new DefaultStatisticsCollector()).process(jar).iterator();
            } catch (Throwable t) {
                System.err.println("JAR_FAIL " + jar.getFileName() + " " + t);
                continue;
            }
            // jNorm's view also contains the whole JDK (DefaultRuntimeAnalysisInputLocation) and
            // view.getClasses() loads every class of every location before filtering application classes,
            // which exhausts the heap after the last application class. Stop once every class of the JAR
            // has been seen (application input location is streamed first).
            java.util.Set<String> expected = new java.util.HashSet<>();
            try (java.util.jar.JarFile jf = new java.util.jar.JarFile(jar.toFile())) {
                jf.stream().map(java.util.jar.JarEntry::getName)
                        .filter(n -> n.endsWith(".class") && !n.startsWith("META-INF/")
                                && !n.endsWith("package-info.class") && !n.endsWith("module-info.class"))
                        .forEach(n -> expected.add(n.substring(0, n.length() - 6)));
            }
            java.util.Set<String> seen = new java.util.HashSet<>();
            int idx = 0;
            while (!seen.containsAll(expected)) {
                long tc = System.currentTimeMillis();
                if (TRACE) System.err.println("NEXT " + idx);
                JavaSootClass c;
                try {
                    if (!it.hasNext()) break;
                    c = it.next();
                } catch (Exception t) {
                    System.err.println("FAILNEXT " + jar.getFileName() + " #" + idx + " " + t);
                    break; // cannot tell which class failed; the unseen ones are reported as FAIL below
                }
                idx++;
                String name = internalName(c);
                seen.add(name);
                if (name.endsWith("package-info") || name.endsWith("module-info") || name.startsWith("META-INF")) continue;
                try {
                    qualified.put(c, hash(canonical(print(c))));
                } catch (Exception t) {
                    failed.add(name);
                    if (TRACE) System.err.println("FAILCLASS " + name + " " + t);
                }
                if (TRACE) System.err.println("END " + name + " ms=" + (System.currentTimeMillis() - tc));
            }
            // pass 2: unqualified, printing the same (already normalized) classes under the interceptor
            Map<JavaSootClass, String> unqualified = new LinkedHashMap<>();
            unqualifier.intercept(() -> {
                for (JavaSootClass c : qualified.keySet()) {
                    try {
                        String txt = print(c);
                        if (TEXT_DIR != null) {
                            Path f = Path.of(TEXT_DIR, jar.getFileName().toString(), internalName(c).replace('/', '.') + ".jimple");
                            Files.createDirectories(f.getParent());
                            Files.writeString(f, txt);
                        }
                        unqualified.put(c, hash(unqualifyClassConstants(canonical(txt))));
                    } catch (Throwable t) {
                        unqualified.put(c, "FAIL");
                    }
                }
            });

            try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(out))) {
                for (Map.Entry<JavaSootClass, String> e : qualified.entrySet()) {
                    JavaSootClass c = e.getKey();
                    w.println(internalName(c) + "\t" + c.getType().getClassName() + "\t" + e.getValue() + "\t"
                            + unqualified.get(c));
                }
                for (String name : expected) {
                    if (!seen.contains(name)) failed.add(name);
                }
                for (String name : failed) {
                    w.println(name + "\t" + name.substring(name.lastIndexOf('/') + 1) + "\tFAIL\tFAIL");
                }
            }
            System.err.printf("DONE %s classes=%d failed=%d ms=%d%n", jar.getFileName(), qualified.size(),
                    failed.size(), System.currentTimeMillis() - t0);
        }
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

    /**
     * Adapter fix 1: JimplePrinter's "deterministic" member order depends on fully-qualified names, so a
     * relocated class prints its (identical) members in a different order. Sort the member blocks (fields,
     * method declarations, method bodies) so the fingerprint is order-insensitive.
     */
    static String canonical(String txt) {
        String[] lines = txt.split("\n", -1);
        int open = -1, close = -1;
        for (int i = 0; i < lines.length; i++) {
            if (open < 0 && lines[i].equals("{")) open = i;
            if (lines[i].equals("}")) close = i;
        }
        if (open < 0 || close < open) return txt;
        List<String> members = new ArrayList<>();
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
            } else if (depth == 0 && l.endsWith(";")) { members.add(cur.toString()); cur.setLength(0); }
        }
        if (cur.length() > 0) members.add(cur.toString());
        java.util.Collections.sort(members);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i <= open; i++) out.append(lines[i]).append('\n');
        for (String m : members) out.append(m);
        return out.append("}\n").toString();
    }

    /** Adapter fix 2: class constants print as raw descriptors that jNorm's unqualifier does not intercept. */
    static final java.util.regex.Pattern CLASS_CONST = java.util.regex.Pattern.compile("\"(\\[*)L(?:[\\w$]+/)+([\\w$]+);\"");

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
