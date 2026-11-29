import de.upb.sse.unshade.core.hashing.XxHash128HashGenerator;
import de.upb.sse.unshade.core.model.entities.ClassInfo;
import de.upb.sse.unshade.core.service.impl.JarProcessingServiceImpl;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

/**
 * Dumps Unshade's per-class fingerprints for each JAR given on the command line, using Unshade's own
 * JarProcessingServiceImpl.processJar (same ASM rewrite + xxHash128), so the containment analysis
 * done in Python sees exactly the hashes Unshade stores in its database.
 *
 * Usage: java -cp unshade-cli.jar:. HashDump out_dir jar1 jar2 ...
 * Writes out_dir/<jar file name>.tsv with columns: class, unqualified_class, qualified_hash, unqualified_hash
 */
public class HashDump {
    public static void main(String[] args) throws Exception {
        Path outDir = Path.of(args[0]);
        Files.createDirectories(outDir);
        JarProcessingServiceImpl svc = new JarProcessingServiceImpl(new XxHash128HashGenerator(), null);
        for (int i = 1; i < args.length; i++) {
            Path jar = Path.of(args[i]);
            Path out = outDir.resolve(jar.getFileName().toString() + ".tsv");
            Path tmp = outDir.resolve(jar.getFileName().toString() + ".tsv.tmp");
            try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(tmp))) {
                svc.processJar(jar).stream()
                        .sorted(Comparator.comparing(ClassInfo::getClassName))
                        .forEach(c -> w.println(c.getClassName() + "\t" + c.getUnqualifiedClassName() + "\t"
                                + c.getQualifiedHash() + "\t" + c.getUnqualifiedHash()));
            } catch (Throwable t) {   // one unreadable JAR must not stop the batch; no .tsv = not fingerprinted
                System.out.println("HASHDUMP_FAIL " + jar.getFileName() + " " + t);
                Files.deleteIfExists(tmp);
                continue;
            }
            Files.move(tmp, out, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
