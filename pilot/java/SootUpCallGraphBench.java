import sootup.core.inputlocation.AnalysisInputLocation;
import sootup.core.jimple.common.constant.MethodHandle;
import sootup.core.jimple.common.expr.AbstractInvokeExpr;
import sootup.core.jimple.common.expr.JDynamicInvokeExpr;
import sootup.core.jimple.common.expr.JInterfaceInvokeExpr;
import sootup.core.jimple.common.expr.JVirtualInvokeExpr;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.model.Body;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.core.signatures.SootClassMemberSignature;
import sootup.core.typehierarchy.ViewTypeHierarchy;
import sootup.core.types.ClassType;
import sootup.core.types.Type;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.AnnotationUsage;
import sootup.java.core.JavaSootClass;
import sootup.java.core.JavaSootMethod;
import sootup.java.core.views.JavaView;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Real SootUp Class Hierarchy Analysis (CHA) Call Graph Reachability Baseline.
 *
 * Supports regular JARs, shaded fat JARs, and Spring Boot nested JARs
 * (automatically extracts BOOT-INF/classes and BOOT-INF/lib/*.jar to a temp classpath).
 *
 * Usage:
 *   java -cp jnorm-core.jar:. SootUpCallGraphBench \
 *        --jar <target.jar> [--entry Class#method] --target Class#method [--target ...]
 */
public final class SootUpCallGraphBench {

    private static final Set<String> ENTRY_ANNOTATIONS = Set.of(
            "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
            "DeleteMapping", "PatchMapping", "Scheduled", "EventListener",
            "KafkaListener", "RabbitListener", "JmsListener", "MessageMapping",
            "Path", "GET", "POST", "PUT", "DELETE", "WebServlet", "WebFilter",
            "RestController", "Controller", "SpringBootApplication"
    );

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

    private static String unqType(Type t) {
        String s = t.toString();
        int idx = s.lastIndexOf('.');
        return idx >= 0 ? s.substring(idx + 1) : s;
    }

    private static String methodKey(MethodSignature sig) {
        String cls = sig.getDeclClassType().getFullyQualifiedName().replace('.', '/');
        StringBuilder sb = new StringBuilder();
        sb.append(cls).append('#').append(sig.getName()).append('(');
        List<Type> params = sig.getParameterTypes();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(unqType(params.get(i)));
        }
        sb.append(')');
        return sb.toString();
    }

    private static String subSigKey(String name, List<Type> params) {
        StringBuilder sb = new StringBuilder();
        sb.append(name).append('(');
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(unqType(params.get(i)));
        }
        sb.append(')');
        return sb.toString();
    }

    private static boolean hasEntryAnnotation(Iterable<AnnotationUsage> anns) {
        for (AnnotationUsage au : anns) {
            String name = au.getAnnotation().getFullyQualifiedName();
            String simple = name.contains(".") ? name.substring(name.lastIndexOf('.') + 1) : name;
            if (ENTRY_ANNOTATIONS.contains(simple)) return true;
        }
        return false;
    }

    private static List<String> prepareClasspath(Path jar, Path tempDir) throws IOException {
        List<String> cpEntries = new ArrayList<>();
        boolean isSpringBoot = false;
        try (JarFile jf = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> en = jf.entries();
            Path bootClasses = tempDir.resolve("boot_classes");
            Path bootLibs = tempDir.resolve("boot_libs");
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String nm = e.getName();
                if (e.isDirectory()) continue;
                if (nm.startsWith("BOOT-INF/classes/") && nm.endsWith(".class")) {
                    isSpringBoot = true;
                    String rel = nm.substring("BOOT-INF/classes/".length());
                    Path dst = bootClasses.resolve(rel);
                    Files.createDirectories(dst.getParent());
                    try (InputStream is = jf.getInputStream(e)) {
                        Files.write(dst, is.readAllBytes());
                    }
                } else if (nm.startsWith("BOOT-INF/lib/") && nm.endsWith(".jar")) {
                    isSpringBoot = true;
                    Path dst = bootLibs.resolve(Path.of(nm).getFileName().toString());
                    Files.createDirectories(dst.getParent());
                    try (InputStream is = jf.getInputStream(e)) {
                        Files.write(dst, is.readAllBytes());
                    }
                    cpEntries.add(dst.toString());
                }
            }
            if (Files.isDirectory(bootClasses)) {
                cpEntries.add(0, bootClasses.toString());
            }
        }
        if (!isSpringBoot) {
            cpEntries.add(jar.toString());
        }
        return cpEntries;
    }

    private static void deleteRec(Path p) {
        try {
            if (!Files.exists(p)) return;
            try (var s = Files.walk(p)) {
                s.sorted(Comparator.reverseOrder()).forEach(f -> {
                    try { Files.deleteIfExists(f); } catch (IOException ignored) {}
                });
            }
        } catch (IOException ignored) {
        }
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    public static void main(String[] args) throws Exception {
        Path jar = null;
        List<String> explicitEntries = new ArrayList<>();
        List<String> targets = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--jar" -> jar = Path.of(args[++i]);
                case "--entry" -> explicitEntries.add(args[++i]);
                case "--target" -> targets.add(args[++i]);
                default -> {
                    if (jar == null) jar = Path.of(args[i]);
                }
            }
        }
        if (jar == null) {
            System.err.println("Usage: SootUpCallGraphBench --jar <jar> [--entry C#m] --target C#m");
            System.exit(2);
        }

        long t0 = System.nanoTime();
        Path tmp = Files.createTempDirectory("sootup-cg-");
        try {
            List<String> cpList = prepareClasspath(jar, tmp);
            List<AnalysisInputLocation> locs = new ArrayList<>();
            for (String cp : cpList) {
                locs.add(new JavaClassPathAnalysisInputLocation(cp, SourceType.Application));
            }
            JavaView view = new JavaView(locs);
            ViewTypeHierarchy hierarchy = new ViewTypeHierarchy(view);

            // Index concrete methods by (classFqn, subSig)
            Map<String, JavaSootClass> classByFqn = new HashMap<>();
            Map<String, Map<String, String>> methodsByClass = new HashMap<>();
            Map<String, Set<String>> adj = new HashMap<>();
            Set<String> allNodes = new HashSet<>();
            Set<String> entryNodes = new LinkedHashSet<>();

            List<JavaSootClass> allClasses = view.getClasses().toList();
            for (JavaSootClass c : allClasses) {
                String fqn = c.getType().getFullyQualifiedName();
                classByFqn.put(fqn, c);
                boolean clsEntryAnn = hasEntryAnnotation(c.getAnnotations());
                Map<String, String> cmap = methodsByClass.computeIfAbsent(fqn, k -> new HashMap<>());
                for (JavaSootMethod m : c.getMethods()) {
                    String mk = methodKey(m.getSignature());
                    if (m.isConcrete() && m.hasBody()) {
                        cmap.put(subSigKey(m.getName(), m.getParameterTypes()), mk);
                        allNodes.add(mk);
                        boolean isMain = m.isPublic() && m.isStatic() && "main".equals(m.getName())
                                && m.getParameterCount() == 1
                                && m.getParameterType(0).toString().equals("java.lang.String[]");
                        if (isMain || hasEntryAnnotation(m.getAnnotations()) || (clsEntryAnn && m.isPublic())) {
                            entryNodes.add(mk);
                        }
                    }
                }
            }

            // Explicit CLI entry points
            for (String ent : explicitEntries) {
                String normEnt = ent.replace('.', '/');
                for (String n : allNodes) {
                    if (n.equals(normEnt) || n.startsWith(normEnt + "(")) {
                        entryNodes.add(n);
                    }
                }
            }

            // Build full CHA call graph
            int edgeCount = 0;
            for (JavaSootClass c : allClasses) {
                for (JavaSootMethod m : c.getMethods()) {
                    if (!m.isConcrete() || !m.hasBody()) continue;
                    String srcKey = methodKey(m.getSignature());
                    Body body;
                    try {
                        body = m.getBody();
                    } catch (Throwable ignored) {
                        continue;
                    }
                    Set<String> outSet = adj.computeIfAbsent(srcKey, k -> new HashSet<>());
                    for (Stmt st : body.getStmtGraph().getStmts()) {
                        if (!st.isInvokableStmt()) continue;
                        Optional<AbstractInvokeExpr> invOpt = st.asInvokableStmt().getInvokeExpr();
                        if (invOpt.isEmpty()) continue;
                        AbstractInvokeExpr inv = invOpt.get();

                        if (inv instanceof JDynamicInvokeExpr dyn) {
                            for (var barg : dyn.getBootstrapArgs()) {
                                if (barg instanceof MethodHandle mh) {
                                    SootClassMemberSignature<?> ref = mh.getReferenceSignature();
                                    if (ref instanceof MethodSignature targetSig) {
                                        String tk = methodKey(targetSig);
                                        if (outSet.add(tk)) edgeCount++;
                                    }
                                }
                            }
                            continue;
                        }

                        MethodSignature targetSig = inv.getMethodSignature();
                        String directKey = methodKey(targetSig);
                        if (outSet.add(directKey)) edgeCount++;

                        ClassType decl = targetSig.getDeclClassType();
                        String subKey = subSigKey(targetSig.getName(), targetSig.getParameterTypes());

                        // Inherited target up superclass chain
                        if (hierarchy.contains(decl)) {
                            ClassType cur = decl;
                            int guard = 0;
                            while (guard++ < 32) {
                                Map<String, String> cm = methodsByClass.get(cur.getFullyQualifiedName());
                                if (cm != null && cm.containsKey(subKey)) {
                                    if (outSet.add(cm.get(subKey))) edgeCount++;
                                    break;
                                }
                                Optional<ClassType> sup = hierarchy.superClassOf(cur);
                                if (sup.isEmpty() || !hierarchy.contains(sup.get())) break;
                                cur = sup.get();
                            }
                        }

                        // CHA polymorphic dispatch for virtual/interface invocations
                        if ((inv instanceof JVirtualInvokeExpr || inv instanceof JInterfaceInvokeExpr)
                                && hierarchy.contains(decl)) {
                            try {
                                List<ClassType> subs = hierarchy.subtypesOf(decl).toList();
                                for (ClassType sub : subs) {
                                    Map<String, String> cm = methodsByClass.get(sub.getFullyQualifiedName());
                                    if (cm != null && cm.containsKey(subKey)) {
                                        if (outSet.add(cm.get(subKey))) edgeCount++;
                                    }
                                }
                            } catch (Throwable ignoredCha) {
                            }
                        }
                    }
                }
            }

            // BFS from all entryNodes
            Map<String, String> parent = new HashMap<>();
            ArrayDeque<String> q = new ArrayDeque<>();
            for (String e : entryNodes) {
                if (!parent.containsKey(e)) {
                    parent.put(e, "");
                    q.add(e);
                }
            }
            while (!q.isEmpty()) {
                String u = q.poll();
                for (String v : adj.getOrDefault(u, Set.of())) {
                    if (!parent.containsKey(v)) {
                        parent.put(v, u);
                        q.add(v);
                    }
                }
            }

            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            StringBuilder json = new StringBuilder(512);
            json.append("{\"jar\":\"").append(jsonEscape(jar.getFileName().toString()))
                .append("\",\"classes\":").append(allClasses.size())
                .append(",\"nodes\":").append(allNodes.size())
                .append(",\"edges\":").append(edgeCount)
                .append(",\"entry_count\":").append(entryNodes.size())
                .append(",\"reachable_nodes\":").append(parent.size())
                .append(",\"elapsed_ms\":").append(String.format(Locale.US, "%.2f", ms))
                .append(",\"vmhwm_kb\":").append(readVmHwmKb())
                .append(",\"targets\":[");

            for (int ti = 0; ti < targets.size(); ti++) {
                if (ti > 0) json.append(',');
                String t = targets.get(ti);
                String normT = t.replace('.', '/');
                String matchedNode = null;
                // Prefer exact internal class#method match, else simple class#method suffix
                for (String rn : parent.keySet()) {
                    if (rn.equals(normT) || rn.startsWith(normT + "(")) {
                        matchedNode = rn;
                        break;
                    }
                }
                if (matchedNode == null && !normT.contains("/")) {
                    for (String rn : parent.keySet()) {
                        int slash = rn.lastIndexOf('/');
                        String tail = slash >= 0 ? rn.substring(slash + 1) : rn;
                        if (tail.equals(normT) || tail.startsWith(normT + "(")) {
                            matchedNode = rn;
                            break;
                        }
                    }
                }
                boolean reach = matchedNode != null;
                List<String> path = new ArrayList<>();
                if (reach) {
                    String cur = matchedNode;
                    int guard = 0;
                    while (cur != null && !cur.isEmpty() && guard++ < 64) {
                        path.add(cur);
                        cur = parent.get(cur);
                    }
                    Collections.reverse(path);
                }
                json.append("{\"target\":\"").append(jsonEscape(t))
                    .append("\",\"reachable\":").append(reach)
                    .append(",\"path\":[");
                for (int pi = 0; pi < path.size(); pi++) {
                    if (pi > 0) json.append(',');
                    json.append('"').append(jsonEscape(path.get(pi))).append('"');
                }
                json.append("]}");
            }
            json.append("]}");
            System.out.println("SOOTUP_CG\t" + json);
        } finally {
            deleteRec(tmp);
        }
    }
}
