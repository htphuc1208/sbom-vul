import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;

/**
 * Valid JVM bytecode JAR mutator using ASM 9.4 for controlled SOTA benchmark conditions:
 *   - strip-debug : strips LineNumberTable, LocalVariableTable, LocalVariableTypeTable, SourceFile (javac -g:none equivalent)
 *   - shade       : relocates package prefixes (e.g. `org/apache/commons` -> `com/vendor/shaded/org/apache/commons`)
 *                   via ASM ClassRemapper (updating descriptors, constant pool, and zip paths).
 *
 * Usage:
 *   java -cp asm-9.4.jar:asm-commons-9.4.jar:. JarMutator strip-debug <in.jar> <out.jar>
 *   java -cp asm-9.4.jar:asm-commons-9.4.jar:. JarMutator shade <in.jar> <out.jar> <shadePrefix>
 */
public final class JarMutator {

    private static boolean isJdkInternal(String internalName) {
        return internalName.startsWith("java/")
                || internalName.startsWith("javax/")
                || internalName.startsWith("sun/")
                || internalName.startsWith("com/sun/")
                || internalName.startsWith("jdk/")
                || internalName.startsWith("org/w3c/")
                || internalName.startsWith("org/xml/")
                || internalName.startsWith("org/ietf/");
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: JarMutator <strip-debug|shade> <in.jar> <out.jar> [shadePrefix]");
            System.exit(2);
        }
        String mode = args[0];
        Path inJar = Path.of(args[1]);
        Path outJar = Path.of(args[2]);
        String shadePrefix = (args.length >= 4 ? args[3] : "com/vendor/shaded").replace('.', '/');
        while (shadePrefix.endsWith("/")) {
            shadePrefix = shadePrefix.substring(0, shadePrefix.length() - 1);
        }
        final String prefix = shadePrefix;

        // Collect all non-JDK internal class names inside inJar so ClassRemapper only rewrites library-internal types
        Set<String> ownClasses = new HashSet<>();
        try (JarFile jf = new JarFile(inJar.toFile())) {
            Enumeration<JarEntry> en = jf.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String nm = e.getName();
                if (!e.isDirectory() && nm.endsWith(".class") && !nm.startsWith("META-INF/")) {
                    ownClasses.add(nm.substring(0, nm.length() - 6));
                }
            }
        }
        Set<String> ownRoots = new HashSet<>();
        for (String c : ownClasses) {
            int slash = c.indexOf('/');
            if (slash > 0 && !isJdkInternal(c)) {
                int slash2 = c.indexOf('/', slash + 1);
                ownRoots.add(slash2 > 0 ? c.substring(0, slash2) : c.substring(0, slash));
            }
        }

        Remapper remapper = new Remapper() {
            @Override
            public String map(String internalName) {
                if (internalName == null || isJdkInternal(internalName)) {
                    return internalName;
                }
                if (ownClasses.contains(internalName)) {
                    return prefix + "/" + internalName;
                }
                for (String r : ownRoots) {
                    if (internalName.startsWith(r + "/") || internalName.equals(r)) {
                        return prefix + "/" + internalName;
                    }
                }
                return internalName;
            }
        };

        if (outJar.getParent() != null) {
            Files.createDirectories(outJar.getParent());
        }

        try (JarFile jf = new JarFile(inJar.toFile());
             JarOutputStream jos = new JarOutputStream(Files.newOutputStream(outJar))) {
            Set<String> written = new HashSet<>();
            Enumeration<JarEntry> en = jf.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String nm = e.getName();
                if (e.isDirectory()) continue;
                // Skip signature files when rewriting
                if (nm.startsWith("META-INF/") && (nm.endsWith(".SF") || nm.endsWith(".RSA") || nm.endsWith(".DSA") || nm.endsWith(".EC"))) {
                    continue;
                }
                if ("shade".equals(mode) && nm.startsWith("META-INF/maven/")) {
                    // Shaded fat JAR strips upstream pom.properties / pom.xml
                    continue;
                }
                byte[] data;
                try (InputStream is = jf.getInputStream(e)) {
                    data = is.readAllBytes();
                }

                String outName = nm;
                byte[] outBytes = data;
                if (nm.endsWith(".class") && !nm.startsWith("META-INF/") && !nm.endsWith("module-info.class")) {
                    try {
                        ClassReader cr = new ClassReader(data);
                        ClassWriter cw = new ClassWriter(0);
                        if ("strip-debug".equals(mode)) {
                            cr.accept(cw, ClassReader.SKIP_DEBUG);
                            outBytes = cw.toByteArray();
                        } else if ("shade".equals(mode)) {
                            String internal = nm.substring(0, nm.length() - 6);
                            String mapped = remapper.map(internal);
                            outName = mapped + ".class";
                            ClassVisitor cv = new ClassRemapper(cw, remapper);
                            cr.accept(cv, ClassReader.EXPAND_FRAMES);
                            outBytes = cw.toByteArray();
                        }
                    } catch (Throwable ignored) {
                        outBytes = data;
                    }
                }
                if (written.add(outName)) {
                    JarEntry ne = new JarEntry(outName);
                    jos.putNextEntry(ne);
                    jos.write(outBytes);
                    jos.closeEntry();
                }
            }
        }
    }
}
