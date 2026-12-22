import com.google.gson.Gson;
import de.upb.sse.jaralyzer.cli.JaralyzerApp;
import de.upb.sse.jaralyzer.core.model.indication.Indication;
import de.upb.sse.jaralyzer.core.model.matches.BranchMatch;
import de.upb.sse.jaralyzer.core.model.reports.impl.CveReport;
import de.upb.sse.jaralyzer.core.services.ScanService;
import de.upb.sse.jaralyzer.core.services.indication.VulnerabilityIndicationService;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.PrintWriter;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Runs the AUTHORS' released Jaralyzer (ICSE 2026, v0.0.1 JAR, unmodified) over a list of JARs in one JVM.
 *
 * Released behaviour changed in one place only: when a branch is UNDECIDED, the released code throws
 * ("Unsupported IndicationType for branch aggregation") and the whole scan is lost. Here undecided branches
 * are left out of the branch vote; with none left, the authors' own method returns UNDECIDED. Every CVE where
 * that happened is marked "released_version_crashes".
 *
 * Usage: java -cp <BOOT-INF/classes>:<BOOT-INF/lib/*>:. JaralyzerOfficialRunner <kb.db> <list.tsv: id TAB jar> <out.jsonl>
 */
public final class JaralyzerOfficialRunner {

    @Configuration
    static class UndecidedBranchFix {
        @Bean
        static BeanPostProcessor undecidedBranchFix() {
            return new BeanPostProcessor() {
                @Override
                public Object postProcessAfterInitialization(Object bean, String name) {
                    if (!(bean instanceof VulnerabilityIndicationService)) return bean;
                    return Proxy.newProxyInstance(bean.getClass().getClassLoader(),
                            new Class<?>[]{VulnerabilityIndicationService.class}, (p, m, a) -> {
                                Object[] args = a;
                                if (m.getName().equals("getVulnerabilityIndicationForBranches")) {
                                    @SuppressWarnings("unchecked") List<BranchMatch> all = (List<BranchMatch>) a[0];
                                    args = new Object[]{all.stream().filter(b -> !undecided(b)).toList()};
                                }
                                try {
                                    return m.invoke(bean, args);
                                } catch (InvocationTargetException e) {
                                    throw e.getCause();
                                }
                            });
                }
            };
        }
    }

    static boolean undecided(BranchMatch b) {
        return b.getVulIndication().getIndication() == Indication.UNDECIDED;
    }

    public static void main(String[] args) throws Exception {
        SpringApplication app = new SpringApplication(JaralyzerApp.class, UndecidedBranchFix.class);
        app.setAdditionalProfiles("sqlite");
        Gson gson = new Gson();
        try (ConfigurableApplicationContext ctx = app.run("--spring.datasource.url=jdbc:sqlite:" + args[0], "--logging.level.root=ERROR");
             PrintWriter out = new PrintWriter(Files.newBufferedWriter(Path.of(args[2])))) {
            ScanService scan = ctx.getBean(ScanService.class);
            for (String line : Files.readAllLines(Path.of(args[1]))) {
                String[] f = line.split("\t");
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", f[0]);
                List<Map<String, Object>> found = new ArrayList<>();
                for (boolean repack : new boolean[]{false, true}) {
                    String mode = repack ? "repackaging" : "default";
                    long t = System.nanoTime();
                    try {
                        for (CveReport c : scan.scanJar(Path.of(f[1]), repack).getMatchedCves()) {
                            Map<String, Object> r = new LinkedHashMap<>();
                            r.put("cve", c.getId());
                            r.put("mode", mode);
                            r.put("indication", c.getVulIndication().getIndication().name());
                            r.put("released_version_crashes", c.getBranchMatches().stream().anyMatch(JaralyzerOfficialRunner::undecided));
                            found.add(r);
                        }
                    } catch (Throwable e) {
                        row.put("error_" + mode, e.toString());
                    }
                    row.put("ms_" + mode, (System.nanoTime() - t) / 1_000_000);
                }
                row.put("cves", found);
                out.println(gson.toJson(row));
                out.flush();
            }
        }
    }
}
