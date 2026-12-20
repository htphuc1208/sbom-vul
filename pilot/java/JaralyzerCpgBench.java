import de.upb.sse.jnorm.core.config.ProcessingConfig;
import de.upb.sse.jnorm.core.processing.JNormRunner;
import de.upb.sse.jnorm.core.stats.DefaultStatisticsCollector;
import de.upb.sse.jnorm.unqualifier.JavaClassTypeInterceptor;
import sootup.analysis.intraprocedural.reachingdefs.ReachingDefs;
import sootup.core.graph.StmtGraph;
import sootup.core.jimple.common.Local;
import sootup.core.jimple.common.LValue;
import sootup.core.jimple.common.Value;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.model.Body;
import sootup.core.types.Type;
import sootup.core.util.printer.JimplePrinter;
import sootup.java.core.JavaSootClass;
import sootup.java.core.JavaSootMethod;

import java.io.BufferedWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jaralyzer-style (ICSE 2026) SootUp Jimple CPG/PDG Triplet + jNorm Method-Hash Extractor.
 *
 * Uses official jNorm (JNormRunner, Default -o -n) + SootUp StmtGraph (CFG) +
 * SootUp ReachingDefs (intraprocedural PDG data-dependency edges) to extract:
 *   1. Unqualified jNorm method hash (jNorm Method-Hash baseline)
 *   2. Normalized Jimple CPG triplets (CFG_SEQ, CFG_BR, CFG_EXC, PDG_DEF)
 *   3. Class method-name context set (for Jaralyzer ICSE 2026 Class-Context Jaccard)
 *
 * Usage:
 *   java -cp jnorm-core.jar:jnorm-unqualifier.jar:. JaralyzerCpgBench \
 *        --out <out_dir> <jar1> [jar2 ...]
 */
public final class JaralyzerCpgBench {

    private static final Pattern QUAL_TYPE = Pattern.compile("(?:[a-z_$][\\w$]*\\.)+([A-Z][\\w$]*)");
    private static final Pattern CLASS_CONST = Pattern.compile("\"(\\[*)L(?:[\\w$]+/)+([\\w$]+);\"");
    private static final Pattern METHOD_SIG = Pattern.compile("([\\w$<>]+)\\(([^)]*)\\)");

    private static long readVmHwmKb() {
        try {
            for (String line : Files.readAllLines(Path.of("/proc/self/status"))) {
                if (line.startsWith("VmHWM:")) {
                    String[] p = line.trim().split("\\s+");
                    if (p.length >= 2) return Long.parseLong(p[1]);
                }
            }
        } catch (Throwable ignored) {
        }
        return -1L;
    }

    private static String unqualifyType(Type t) {
        String s = t.toString();
        int idx = s.lastIndexOf('.');
        return (idx >= 0) ? s.substring(idx + 1) : s;
    }

    private static String unqSig(JavaSootMethod m) {
        StringBuilder sb = new StringBuilder();
        sb.append(m.getName()).append('(');
        List<Type> params = m.getParameterTypes();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(unqualifyType(params.get(i)));
        }
        sb.append(')');
        return sb.toString();
    }

    private static String canonStmt(Stmt s, Set<String> localNames) {
        if (s == null) return "NULL";
        String raw = s.toString();
        // Strip fully-qualified Java type prefixes so relocated/shaded packages match
        raw = QUAL_TYPE.matcher(raw).replaceAll("$1");
        raw = CLASS_CONST.matcher(raw).replaceAll("\"$1L$2;\"");
        // Strip Jimple signature brackets <Class: Ret method(Args)> -> Class.method(Args)
        raw = raw.replace("<", "").replace(">", "");
        // Alpha-normalize local variable identifiers token-by-token
        StringBuilder out = new StringBuilder(raw.length());
        int n = raw.length();
        boolean inQuote = false;
        int i = 0;
        while (i < n) {
            char ch = raw.charAt(i);
            if (ch == '"' && (i == 0 || raw.charAt(i - 1) != '\\')) {
                inQuote = !inQuote;
                out.append(ch);
                i++;
                continue;
            }
            if (!inQuote && (Character.isJavaIdentifierStart(ch) || ch == '#')) {
                int j = i + 1;
                while (j < n && (Character.isJavaIdentifierPart(raw.charAt(j)) || raw.charAt(j) == '#')) {
                    j++;
                }
                String tok = raw.substring(i, j);
                if (localNames.contains(tok)) {
                    out.append("$L");
                } else {
                    out.append(tok);
                }
                i = j;
            } else {
                out.append(ch);
                i++;
            }
        }
        String collapsed = out.toString().replaceAll("\\s+", " ").trim();
        if (collapsed.length() > 160) {
            collapsed = collapsed.substring(0, 160);
        }
        return collapsed;
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static String sha16(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", d[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, String> extractJNormMethodHashes(JavaSootClass c, JavaClassTypeInterceptor unq) {
        Map<String, String> out = new LinkedHashMap<>();
        try {
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);
            JimplePrinter printer = new JimplePrinter(JimplePrinter.Option.Deterministic);
            printer.printTo(c, pw);
            pw.flush();
            String jimple = sw.toString();
            jimple = QUAL_TYPE.matcher(jimple).replaceAll("$1");
            jimple = CLASS_CONST.matcher(jimple).replaceAll("\"$1L$2;\"");

            // Split class Jimple text into individual method bodies
            String[] lines = jimple.split("\\R");
            String curSig = null;
            StringBuilder curBody = new StringBuilder();
            int braceDepth = 0;
            for (String line : lines) {
                String tr = line.trim();
                if (curSig == null) {
                    if (tr.endsWith("{") && tr.contains("(") && tr.contains(")") && !tr.startsWith("class ") && !tr.startsWith("public class ") && !tr.startsWith("interface ")) {
                        Matcher mm = METHOD_SIG.matcher(tr);
                        if (mm.find()) {
                            String mname = mm.group(1);
                            String rawArgs = mm.group(2).trim();
                            String[] parts = rawArgs.isEmpty() ? new String[0] : rawArgs.split("\\s*,\\s*");
                            List<String> argTypes = new ArrayList<>();
                            for (String p : parts) {
                                String[] toks = p.trim().split("\\s+");
                                String t = toks[0];
                                int dot = t.lastIndexOf('.');
                                argTypes.add(dot >= 0 ? t.substring(dot + 1) : t);
                            }
                            curSig = mname + "(" + String.join(",", argTypes) + ")";
                            curBody.setLength(0);
                            curBody.append(tr).append('\n');
                            braceDepth = 1;
                        }
                    }
                } else {
                    curBody.append(tr).append('\n');
                    for (int k = 0; k < tr.length(); k++) {
                        if (tr.charAt(k) == '{') braceDepth++;
                        else if (tr.charAt(k) == '}') braceDepth--;
                    }
                    if (braceDepth <= 0) {
                        out.putIfAbsent(curSig, sha16(curBody.toString()));
                        curSig = null;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        Path outDir = null;
        List<Path> jars = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if ("--out".equals(args[i])) {
                outDir = Path.of(args[++i]);
            } else {
                jars.add(Path.of(args[i]));
            }
        }
        if (outDir == null || jars.isEmpty()) {
            System.err.println("Usage: JaralyzerCpgBench --out <dir> <jar1> [jar2 ...]");
            System.exit(2);
        }
        Files.createDirectories(outDir);

        ProcessingConfig cfg = ProcessingConfig.builder()
                .applyOptimizations(true)
                .applyNormalization(true)
                .applyAggressiveNormalization(false)
                .build();
        JavaClassTypeInterceptor unqualifier = new JavaClassTypeInterceptor();

        for (Path jar : jars) {
            long t0 = System.nanoTime();
            Set<String> expected = new HashSet<>();
            try (JarFile jf = new JarFile(jar.toFile())) {
                jf.stream().map(JarEntry::getName)
                        .filter(n -> n.endsWith(".class") && !n.startsWith("META-INF/")
                                && !n.endsWith("package-info.class") && !n.endsWith("module-info.class"))
                        .forEach(n -> expected.add(n.substring(0, n.length() - 6)));
            }

            Path outFile = outDir.resolve(jar.getFileName().toString() + ".jsonl");
            int okClasses = 0;
            int okMethods = 0;
            Set<String> seen = new HashSet<>();

            try (BufferedWriter bw = Files.newBufferedWriter(outFile, StandardCharsets.UTF_8)) {
                Iterator<JavaSootClass> it = null;
                try {
                    it = new JNormRunner(cfg, new DefaultStatisticsCollector()).process(jar).iterator();
                } catch (Throwable t) {
                    System.err.println("CPG_JAR_FAIL " + jar + " " + t);
                }

                while (it != null && !seen.containsAll(expected)) {
                    JavaSootClass c;
                    try {
                        if (!it.hasNext()) break;
                        c = it.next();
                    } catch (Throwable t) {
                        System.err.println("CPG_NEXT_FAIL " + jar.getFileName() + " " + t);
                        break;
                    }
                    String fqn = c.getType().getFullyQualifiedName();
                    String internal = fqn.replace('.', '/');
                    if (!seen.add(internal)) continue;
                    String simple = internal.contains("/") ? internal.substring(internal.lastIndexOf('/') + 1) : internal;
                    okClasses++;

                    // Class method context (Jaralyzer ICSE 2026 Class-Context Jaccard)
                    TreeSet<String> classMethods = new TreeSet<>();
                    for (JavaSootMethod m : c.getMethods()) {
                        classMethods.add(m.getName());
                    }

                    Map<String, String> jnormHashes = extractJNormMethodHashes(c, unqualifier);

                    for (JavaSootMethod m : c.getMethods()) {
                        if (!m.isConcrete() || !m.hasBody()) continue;
                        String msig = unqSig(m);
                        String jh = jnormHashes.getOrDefault(msig, "");
                        List<String> triplets = new ArrayList<>();
                        try {
                            Body body = m.getBody();
                            StmtGraph<?> graph = body.getStmtGraph();
                            Set<String> localNames = new HashSet<>();
                            for (Local loc : body.getLocals()) {
                                localNames.add(loc.getName());
                            }
                            Map<Stmt, String> labels = new IdentityHashMap<>();
                            List<Stmt> stmts = graph.getStmts();
                            for (Stmt st : stmts) {
                                labels.put(st, canonStmt(st, localNames));
                            }
                            // 1) CFG edges (CFG_SEQ / CFG_BR / CFG_EXC)
                            for (Stmt st : stmts) {
                                String u = labels.get(st);
                                if (u == null) continue;
                                boolean isBr = st.branches();
                                List<Stmt> succs = graph.successors(st);
                                for (Stmt sc : succs) {
                                    String v = labels.get(sc);
                                    if (v != null) {
                                        triplets.add((isBr ? "CFG_BR|" : "CFG_SEQ|") + u + "|" + v);
                                    }
                                }
                                Map<?, Stmt> exMap = graph.exceptionalSuccessors(st);
                                if (exMap != null) {
                                    for (Stmt exc : exMap.values()) {
                                        String v = labels.get(exc);
                                        if (v != null) {
                                            triplets.add("CFG_EXC|" + u + "|" + v);
                                        }
                                    }
                                }
                            }
                            // 2) PDG data-dependency edges via SootUp ReachingDefs
                            try {
                                ReachingDefs rd = new ReachingDefs(graph);
                                Map<Stmt, List<Stmt>> rdMap = rd.getReachingDefs();
                                for (Map.Entry<Stmt, List<Stmt>> ent : rdMap.entrySet()) {
                                    Stmt useStmt = ent.getKey();
                                    String v = labels.get(useStmt);
                                    if (v == null) continue;
                                    Set<Value> uses = new HashSet<>();
                                    useStmt.getUses().forEach(uses::add);
                                    if (uses.isEmpty()) continue;
                                    for (Stmt defStmt : ent.getValue()) {
                                        if (defStmt == useStmt) continue;
                                        Optional<LValue> defOpt = defStmt.getDef();
                                        if (defOpt.isPresent() && uses.contains(defOpt.get())) {
                                            String u = labels.get(defStmt);
                                            if (u != null) {
                                                triplets.add("PDG_DEF|" + u + "|" + v);
                                            }
                                        }
                                    }
                                }
                            } catch (Throwable ignoredRd) {
                                // Fallback gracefully if ReachingDefs fails on unusual bytecode
                            }
                            if (triplets.isEmpty()) {
                                for (Stmt st : stmts) {
                                    String u = labels.get(st);
                                    if (u != null) triplets.add("NODE|" + u);
                                }
                            }
                            if (jh.isEmpty()) {
                                List<String> sortedT = new ArrayList<>(triplets);
                                Collections.sort(sortedT);
                                jh = sha16(String.join("\n", sortedT));
                            }
                        } catch (Throwable ignoredMethod) {
                            continue;
                        }

                        okMethods++;
                        StringBuilder line = new StringBuilder(512);
                        line.append("{\"cls\":\"").append(jsonEscape(internal))
                            .append("\",\"simple\":\"").append(jsonEscape(simple))
                            .append("\",\"mname\":\"").append(jsonEscape(m.getName()))
                            .append("\",\"msig\":\"").append(jsonEscape(msig))
                            .append("\",\"jnorm_hash\":\"").append(jsonEscape(jh))
                            .append("\",\"ctx\":[");
                        int ci = 0;
                        for (String cm : classMethods) {
                            if (ci++ > 0) line.append(',');
                            line.append('"').append(jsonEscape(cm)).append('"');
                        }
                        line.append("],\"triplets\":[");
                        for (int ti = 0; ti < triplets.size(); ti++) {
                            if (ti > 0) line.append(',');
                            line.append('"').append(jsonEscape(triplets.get(ti))).append('"');
                        }
                        line.append("]}\n");
                        bw.write(line.toString());
                    }
                }
            }
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            System.out.printf("CPG_BENCH\t%s\t%d\t%d\t%.2f\t%d%n",
                    jar.getFileName(), okClasses, okMethods, ms, readVmHwmKb());
        }
    }
}
