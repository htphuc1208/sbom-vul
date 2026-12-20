# Verified Silent Hidden Shaded CVEs Dossier (Studies 3 & 4 — Frozen `v5.1`)

> **Auto-generated evidence dossier** from frozen `v5.1` (`ad13abbebcffffcd`) scans on live Maven Central uber-JARs (Study 3) and official Docker images (Study 4).
> Every entry below was **confirmed `affected` by normalized method-bytecode proof** AND **missed by all three metadata scanners (`Trivy`, `Grype`, `OSV-Scanner`)**.

## Part I — Official Production Docker Images (Study 4)

- Strictly CVE-level silent findings (CVE absent anywhere in Trivy/Grype/OSV output): **21** (**20** non-sibling: **12** package-relocated shaded + **8** unrelocated bundled/missing-POM; plus **1** cross-classifier sibling variant).
- Component-pair `(GA, CVE)` silent findings: **30** total = **12** relocated shaded + **11** unrelocated bundled/missing-POM + **7** sibling-artifact variant matches (separated below for full transparency).

### Part I-A — Package-Relocated Shaded Dependencies (12 findings, all strictly CVE-silent)

True package-relocated shaded libraries embedded inside published JARs and completely invisible to Trivy, Grype, and OSV-Scanner.

| # | Official Docker Image | Container Archive Path | Matched GA | Reloc Rule | Confirmed CVE | CVE-Silent? | Tier | Reachability | Bytecode Proof Detail |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `gradle:8-jdk17` | `opt/gradle/lib/kotlin-compiler-embeddable-2.0.21.jar` | `org.jline:jline-reader` | ` -> org/jetbrains/kotlin` | `CVE-2026-77420` | YES | `EXACT_HASH` | `UNREACHABLE_STATIC` | exact normalized method match (2 vulnerable, 0 fixed) |
| 2 | `jetty:12-jdk17` | `usr/local/jetty/lib/ee10/support/org.glassfish.web.jakarta.servlet.jsp.jstl-3.0.1.jar` | `xalan:xalan` | ` -> org/eclipse/tags/shaded` | `CVE-2022-34169` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1225 vulnerable, 0 fixed) |
| 3 | `jetty:12-jdk17` | `usr/local/jetty/lib/ee8/support/org.glassfish.web.javax.servlet.jsp.jstl-1.2.5.jar` | `xalan:xalan` | ` -> com/oracle/wls/shaded` | `CVE-2022-34169` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1225 vulnerable, 0 fixed) |
| 4 | `jetty:12-jdk17` | `usr/local/jetty/lib/ee9/support/org.glassfish.web.jakarta.servlet.jsp.jstl-2.0.0.jar` | `xalan:xalan` | ` -> com/oracle/wls/shaded` | `CVE-2022-34169` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1225 vulnerable, 0 fixed) |
| 5 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `com.fasterxml.jackson.core:jackson-core` | ` -> org/apache/flink/shaded/jackson2;  -> org/apache/flink/kubernetes/shaded` | `CVE-2026-18401` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (4 vulnerable, 0 fixed) |
| 6 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `com.fasterxml.jackson.core:jackson-core` | ` -> org/apache/flink/shaded/jackson2;  -> org/apache/flink/kubernetes/shaded` | `CVE-2026-89425` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (8 vulnerable, 0 fixed) |
| 7 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `com.fasterxml.jackson.core:jackson-databind` | ` -> org/apache/flink/kubernetes/shaded;  -> org/apache/flink/shaded/jackson2` | `CVE-2026-59888` | YES | `SEMANTIC_TRIPLET` | `REACHABLE_REFLECTION` | semantic graph triplet match (2 vulnerable, 0 fixed) |
| 8 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `com.fasterxml.jackson.core:jackson-databind` | ` -> org/apache/flink/kubernetes/shaded;  -> org/apache/flink/shaded/jackson2` | `CVE-2026-59889` | YES | `SEMANTIC_TRIPLET` | `REACHABLE_REFLECTION` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 9 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `com.fasterxml.jackson.core:jackson-databind` | ` -> org/apache/flink/kubernetes/shaded;  -> org/apache/flink/shaded/jackson2` | `CVE-2026-91777` | YES | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (20 vulnerable, 0 fixed) |
| 10 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `com.github.jknack:handlebars` | ` -> wiremock` | `CVE-2026-55760` | YES | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (7 vulnerable, 0 fixed) |
| 11 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `org.apache.httpcomponents.client5:httpclient5` | ` -> wiremock` | `CVE-2026-64607` | YES | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (1 vulnerable, 0 fixed) |
| 12 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `org.apache.httpcomponents.core5:httpcore5-h2` | ` -> wiremock` | `CVE-2026-54428` | YES | `SEMANTIC_TRIPLET` | `REACHABLE_REFLECTION` | semantic graph triplet match (1 vulnerable, 0 fixed) |

### Part I-B — Unrelocated Bundled / Missing-`pom.properties` Archives (11 pairs, 8 strictly CVE-silent)

Unrelocated embedded dependencies inside fat JARs (e.g., `flink-dist`, `StateMachineExample`, `webgoat`) or standalone JARs lacking Maven `pom.properties` metadata.

| # | Official Docker Image | Container Archive Path | Matched GA | Reloc Rule | Confirmed CVE | CVE-Silent? | Tier | Reachability | Bytecode Proof Detail |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `apache/flink:1.20-java17` | `opt/flink/examples/streaming/StateMachineExample.jar` | `org.apache.kafka:kafka-clients` | `unrelocated` | `CVE-2026-35554` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (8 vulnerable, 0 fixed) |
| 2 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `at.yawk.lz4:lz4-java` | `unrelocated` | `CVE-2026-106449` | YES | `SEMANTIC_TRIPLET` | `REACHABLE_REFLECTION` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 3 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `at.yawk.lz4:lz4-java` | `unrelocated` | `CVE-2026-106450` | YES | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (5 vulnerable, 0 fixed) |
| 4 | `apache/flink:1.20-java17` | `opt/flink/lib/flink-dist-1.20.6.jar` | `at.yawk.lz4:lz4-java` | `unrelocated` | `CVE-2026-106451` | YES | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (2 vulnerable, 0 fixed) |
| 5 | `apache/spark:3.5.4-java17` | `opt/spark/jars/gson-2.2.4.jar` | `com.google.code.gson:gson` | `unrelocated` | `CVE-2022-25647` | YES | `MISSING_PROTOCOL_HOOK` | `REACHABLE_REFLECTION` | missing guarded Serializable hook(s) in verified class (1) |
| 6 | `solr:9.7` | `opt/solr-9.7.0/modules/extraction/lib/junrar-7.5.3.jar` | `com.github.junrar:junrar` | `unrelocated` | `CVE-2026-86071` | YES | `SEMANTIC_TRIPLET` | `UNREACHABLE_STATIC` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 7 | `solr:9.7` | `opt/solr-9.7.0/modules/extraction/lib/junrar-7.5.3.jar` | `com.github.junrar:junrar` | `unrelocated` | `CVE-2026-97370` | YES | `EXACT_HASH` | `UNREACHABLE_STATIC` | exact normalized method match (2 vulnerable, 0 fixed) |
| 8 | `trinodb/trino:467` | `usr/lib/trino/lib/io.opentelemetry_opentelemetry-api-1.44.1.jar` | `io.opentelemetry:opentelemetry-api` | `unrelocated` | `CVE-2026-118259` | YES | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (2 vulnerable, 0 fixed) |
| 9 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `org.apache.tomcat:tomcat-catalina` | `unrelocated` | `CVE-2026-65182` | no (pair-only) | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (1 vulnerable, 0 fixed) |
| 10 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `org.apache.tomcat:tomcat-catalina` | `unrelocated` | `CVE-2026-68525` | no (pair-only) | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (4 vulnerable, 0 fixed) |
| 11 | `webgoat/webgoat:latest` | `home/webgoat/webgoat.jar` | `org.apache.tomcat:tomcat-coyote` | `unrelocated` | `CVE-2026-65637` | no (pair-only) | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (1 vulnerable, 0 fixed) |

### Part I-C — Cross-Classifier / Sibling-Artifact Variant Matches (7 pairs, 1 strictly CVE-silent — NOT shaded)

Bytecode matches across sibling Maven artifacts sharing upstream code under different JDK classifiers or `-lite` variants (`bcprov-jdk15on` ↔ `bcprov-jdk14`, `bcpkix-jdk18on` ↔ `bcpkix-*`, `protobuf-java` ↔ `protobuf-javalite`). Kept separate from shaded-dependency counts to avoid conflation.

| # | Official Docker Image | Container Archive Path | Matched GA | Reloc Rule | Confirmed CVE | CVE-Silent? | Tier | Reachability | Bytecode Proof Detail |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `solr:9.7` | `opt/solr-9.7.0/modules/extraction/lib/bcprov-jdk15on-1.70.jar` | `org.bouncycastle:bcprov-jdk14` | `unrelocated` | `CVE-2025-8885` | YES | `EXACT_HASH` | `REACHABLE` | exact normalized method match (10 vulnerable, 0 fixed) |
| 2 | `solr:9.7` | `opt/solr-9.7.0/modules/extraction/lib/bcprov-jdk15on-1.70.jar` | `org.bouncycastle:bcprov-jdk14` | `unrelocated` | `CVE-2023-33202` | no (pair-only) | `EXACT_HASH` | `REACHABLE` | exact normalized method match (14 vulnerable, 0 fixed) |
| 3 | `solr:9.7` | `opt/solr-9.7.0/modules/extraction/lib/protobuf-java-3.25.3.jar` | `com.google.protobuf:protobuf-javalite` | `unrelocated` | `CVE-2024-7254` | no (pair-only) | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (7 vulnerable, 0 fixed) |
| 4 | `apache/nifi:2.0.0` | `opt/nifi/nifi-current/lib/bootstrap/bcpkix-jdk18on-1.78.1.jar` | `org.bouncycastle:bcpkix-debug-jdk14` | `unrelocated` | `CVE-2026-5588` | no (pair-only) | `SEMANTIC_TRIPLET` | `UNREACHABLE_STATIC` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 5 | `apache/nifi:2.0.0` | `opt/nifi/nifi-current/lib/bootstrap/bcpkix-jdk18on-1.78.1.jar` | `org.bouncycastle:bcpkix-debug-jdk15to18` | `unrelocated` | `CVE-2026-5588` | no (pair-only) | `EXACT_HASH` | `UNREACHABLE_STATIC` | exact normalized method match (1 vulnerable, 0 fixed) |
| 6 | `apache/nifi:2.0.0` | `opt/nifi/nifi-current/lib/bootstrap/bcpkix-jdk18on-1.78.1.jar` | `org.bouncycastle:bcpkix-jdk14` | `unrelocated` | `CVE-2026-5588` | no (pair-only) | `SEMANTIC_TRIPLET` | `UNREACHABLE_STATIC` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 7 | `apache/nifi:2.0.0` | `opt/nifi/nifi-current/lib/bootstrap/bcpkix-jdk18on-1.78.1.jar` | `org.bouncycastle:bcpkix-jdk15to18` | `unrelocated` | `CVE-2026-5588` | no (pair-only) | `EXACT_HASH` | `UNREACHABLE_STATIC` | exact normalized method match (1 vulnerable, 0 fixed) |


## Part II — Published Maven Central Uber / Shaded / Fat JARs (Study 3)

- Total silent bytecode-proven `affected` CVEs missed by Trivy + Grype + OSV-Scanner: **22** across **10** published Maven Central uber-JARs.

| # | Published Maven Central Uber-JAR (GAV) | Domain | Hidden Shaded GA | Reloc Rule | Confirmed CVE | Tier | Reachability | Bytecode Proof Detail |
|---:|---|---|---|---|---|---|---|---|
| 1 | `io.prometheus.jmx:jmx_prometheus_javaagent:1.0.1` | `DevTools_CLI_Agents` | `com.google.protobuf:protobuf-javalite` | `com/google/protobuf -> io/prometheus/metrics/shaded/com_google_protobuf_3_25_3` | `CVE-2024-7254` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (7 vulnerable, 0 fixed) |
| 2 | `io.prometheus:prometheus-metrics-shaded-protobuf:1.3.1` | `Enterprise_Web_Sec` | `com.google.protobuf:protobuf-javalite` | `com/google/protobuf -> io/prometheus/metrics/shaded/com_google_protobuf_3_25_3` | `CVE-2024-7254` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (7 vulnerable, 0 fixed) |
| 3 | `org.apache.flink:flink-shaded-jackson:2.22.2-22.0` | `BigData_Streaming` | `com.fasterxml.jackson.core:jackson-core` | ` -> org/apache/flink/shaded/jackson2` | `CVE-2026-89425` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (5 vulnerable, 0 fixed) |
| 4 | `org.apache.flink:flink-shaded-jackson:2.22.2-22.0` | `BigData_Streaming` | `com.fasterxml.jackson.core:jackson-core` | ` -> org/apache/flink/shaded/jackson2` | `CVE-2026-89407` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (2 vulnerable, 0 fixed) |
| 5 | `org.apache.flink:flink-shaded-jackson:2.22.2-22.0` | `BigData_Streaming` | `com.fasterxml.jackson.core:jackson-databind` | ` -> org/apache/flink/shaded/jackson2` | `CVE-2026-91777` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (10 vulnerable, 0 fixed) |
| 6 | `org.apache.flink:flink-shaded-jackson:2.22.2-22.0` | `BigData_Streaming` | `com.fasterxml.jackson.core:jackson-databind` | ` -> org/apache/flink/shaded/jackson2` | `CVE-2026-91776` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (1 vulnerable, 0 fixed) |
| 7 | `org.apache.flink:flink-runtime:2.3.1` | `BigData_Streaming` | `io.airlift:aircompressor` | ` -> org/apache/flink/shaded` | `CVE-2025-67721` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1 vulnerable, 0 fixed) |
| 8 | `org.apache.ratis:ratis-thirdparty-misc:1.1.1` | `Enterprise_Web_Sec` | `io.netty:netty-all` | ` -> org/apache/ratis/thirdparty` | `CVE-2019-16869` | `SEMANTIC_TRIPLET` | `REACHABLE` | semantic graph triplet match (1 vulnerable, 6 fixed) |
| 9 | `org.apache.shiro:shiro-all:1.13.0` | `Enterprise_Web_Sec` | `org.apache.shiro:shiro-core` | `unrelocated` | `CVE-2026-56130` | `EXACT_HASH` | `LIBRARY_API_EXPOSED` | exact normalized method match (2 vulnerable, 0 fixed) |
| 10 | `org.apache.shiro:shiro-all:1.13.0` | `Enterprise_Web_Sec` | `org.apache.shiro:shiro-guice` | `unrelocated` | `CVE-2026-56091` | `SEMANTIC_TRIPLET` | `LIBRARY_API_EXPOSED` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 11 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `com.fasterxml.jackson.core:jackson-core` | ` -> wiremock` | `CVE-2026-89425` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (4 vulnerable, 0 fixed) |
| 12 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `com.fasterxml.jackson.core:jackson-core` | ` -> wiremock` | `CVE-2026-89407` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (2 vulnerable, 0 fixed) |
| 13 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `com.fasterxml.jackson.core:jackson-databind` | ` -> wiremock` | `CVE-2026-91777` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (10 vulnerable, 0 fixed) |
| 14 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `com.fasterxml.jackson.core:jackson-databind` | ` -> wiremock` | `CVE-2026-91776` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1 vulnerable, 0 fixed) |
| 15 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `com.github.jknack:handlebars` | ` -> wiremock` | `CVE-2026-55760` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (7 vulnerable, 0 fixed) |
| 16 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `org.apache.httpcomponents.client5:httpclient5` | ` -> wiremock` | `CVE-2026-64607` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1 vulnerable, 0 fixed) |
| 17 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `org.apache.httpcomponents.core5:httpcore5-h2` | ` -> wiremock` | `CVE-2026-54428` | `SEMANTIC_TRIPLET` | `REACHABLE_REFLECTION` | semantic graph triplet match (1 vulnerable, 0 fixed) |
| 18 | `org.wiremock:wiremock-standalone:3.13.2` | `Enterprise_Web_Sec` | `org.eclipse.jetty.ee8:jetty-ee8-security` | `org/eclipse/jetty/ee8 -> wiremock/org/eclipse/jetty` | `CVE-2026-10050` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (5 vulnerable, 0 fixed) |
| 19 | `io.prometheus.jmx:jmx_prometheus_httpserver:1.0.1` | `Enterprise_Web_Sec` | `com.google.protobuf:protobuf-javalite` | `com/google/protobuf -> io/prometheus/metrics/shaded/com_google_protobuf_3_25_3` | `CVE-2024-7254` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (7 vulnerable, 0 fixed) |
| 20 | `org.apache.directory.studio:org.apache.directory.studio.ldapbrowser.core:2.0.0.v20210717-M17` | `Enterprise_Web_Sec` | `xerces:xercesImpl` | `unrelocated` | `CVE-2013-4002` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (1 vulnerable, 0 fixed) |
| 21 | `org.apache.directory.studio:org.apache.directory.studio.ldapbrowser.core:2.0.0.v20210717-M17` | `Enterprise_Web_Sec` | `xerces:xercesImpl` | `unrelocated` | `CVE-2012-0881` | `EXACT_HASH` | `REACHABLE` | exact normalized method match (21 vulnerable, 0 fixed) |
| 22 | `org.apache.spark:spark-core_2.12:3.5.10` | `BigData_Streaming` | `com.google.protobuf:protobuf-javalite` | `com/google -> org/sparkproject/spark_core` | `CVE-2024-7254` | `EXACT_HASH` | `REACHABLE_REFLECTION` | exact normalized method match (6 vulnerable, 0 fixed) |
