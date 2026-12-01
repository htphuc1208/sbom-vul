# Đánh giá Tự động hóa On-Demand (`OSV → Fix Commit → Method Bytecode`) trên 120 CVE Maven thật

- **Quần thể nguồn (local OSV Maven `all.zip`):** `7.268` advisory, trong đó **`3652`** advisory có đủ cả link commit/PR lẫn phiên bản fixed.
- **Mẫu kiểm thử ngẫu nhiên phân tầng (`seed=20261201`):** **`120` advisory** trải trên **`111` thư viện Maven (`GA`) khác nhau** (tối đa 2 CVE/thư viện, **0 cấu hình thủ công**).

## 1. Tỉ lệ tự động tổng hợp chữ ký mức Method (Automation Funnel)

| Trạng thái giải quyết | Số CVE | Tỉ lệ | Ý nghĩa |
|---|---:|---:|---|
| **`resolved` (Thành công 100% tự động)** | **43** | **35.8%** | Tải `.patch` → trích method Java → tải cặp JAR Maven Central → sinh chữ ký phân biệt |
| `non_method_patch` | 23 | 19.2% | Commit không chạm thân method Java (chỉ đổi config/XML/deps/Kotlin/hoặc diff không tải được) |
| `no_discriminative_signature` | 10 | 8.3% | Method trùng bytecode ở 2 bản (multi-module repo chạm module khác, hoặc chỉ đổi hằng `static final`) |
| `jar_download_failed` | 32 | 26.7% | Phiên bản không có JAR chính trên Maven Central (BOM/POM/repo riêng/quá 35 MB) |
| `no_version_pair` | 12 | 10.0% | Không ghép được cặp biên `(last_affected, first_fixed)` |

## 2. Kiểm chứng độ chính xác trên các phiên bản CHƯA TỪNG THẤY (Unseen Adjacent Releases)

Với mỗi CVE giải được tự động từ cặp biên `(v_vuln, v_fixed)`, thử đánh giá trên **1 bản lỗi cũ hơn (`< v_vuln`)** và **1 bản vá mới hơn (`> v_fixed`)** *không hề dùng khi dựng chữ ký*:

| Phép kiểm chứng | Số JAR thử | Đúng (TP/TN) | Sai (FN/FP) | Chuyển rà soát (`in_triage`) |
|---|---:|---:|---:|---:|
| Bản biên (Sanity — vulnerable) | 43 | 43 | 0 | 0 |
| Bản biên (Sanity — fixed) | 43 | 43 | 0 | 0 |
| **Bản lỗi cũ chưa thấy (`< v_vuln`)** | **42** | **40 TP** | **0 FN** | 2 |
| **Bản vá mới chưa thấy (`> v_fixed`)** | **41** | **35 TN** | **4 FP** | 2 |

- **Precision trên các bản chưa thấy đã quyết định:** **`0.909`** (`40 TP, 4 FP`)
- **Recall trên các bản chưa thấy đã quyết định:** **`1.000`** (`40 TP, 0 FN`) · **Recall tổng (tính cả `in_triage`):** `0.952`
- **Thời gian giải quyết trung bình mỗi CVE (gồm tải mạng lần đầu):** `10179.4 ms` (các lần sau đọc SQLite `< 5 ms`).

## 3. Một số CVE thật giải được tự động (ví dụ ngoài 9 họ mẫu)

| CVE / OSV | Thư viện (`GA`) | Biên `(vuln → fixed)` | Số chữ ký | Unseen Vuln | Unseen Fixed |
|---|---|---|---:|---|---|
| `CVE-2026-59949` | `at.yawk.lz4:lz4-java` | `1.11.0 → 1.11.1` | 4 | `1.10.4` (affected) | `1.11.2` (resolved_with_pedigree) |
| `CVE-2018-12022` | `com.fasterxml.jackson.core:jackson-databind` | `2.7.9.3 → 2.7.9.4` | 1 | `2.7.9.2` (in_triage) | `2.7.9.5` (in_triage) |
| `CVE-2018-11307` | `com.fasterxml.jackson.core:jackson-databind` | `2.7.9.3 → 2.7.9.4` | 1 | `2.7.9.2` (in_triage) | `2.7.9.5` (in_triage) |
| `CVE-2026-41245` | `com.github.junrar:junrar` | `7.5.9 → 7.5.10` | 2 | `7.5.8` (affected) | `7.6.0` (resolved_with_pedigree) |
| `CVE-2020-8929` | `com.google.crypto.tink:tink` | `1.4.0 → 1.5.0` | 9 | `1.4.0-rc2` (affected) | `1.6.0` (resolved_with_pedigree) |
| `CVE-2024-4701` | `com.netflix.genie:genie-web` | `4.3.17 → 4.3.18` | 1 | `4.3.16` (affected) | `4.3.19` (resolved_with_pedigree) |
| `CVE-2025-53864` | `com.nimbusds:nimbus-jose-jwt` | `10.0.1 → 10.0.2` | 3 | `10.0` (affected) | `10.1` (resolved_with_pedigree) |
| `CVE-2025-27136` | `io.github.robothy:local-s3-rest` | `1.20 → 1.21` | 2 | `1.19` (affected) | `1.22` (resolved_with_pedigree) |
| `CVE-2024-29025` | `io.netty:netty-codec-http` | `4.1.107.Final → 4.1.108.Final` | 10 | `4.1.106.Final` (affected) | `4.1.109.Final` (resolved_with_pedigree) |
| `CVE-2020-15250` | `junit:junit` | `4.13 → 4.13.1` | 3 | `4.13-rc-2` (affected) | `4.13.2` (resolved_with_pedigree) |
| `CVE-2026-61570` | `net.sf.mpxj:mpxj` | `16.4.0 → 16.4.1` | 2 | `16.3.0` (affected) | `16.5.0` (resolved_with_pedigree) |
| `CVE-2024-49771` | `net.sf.mpxj:mpxj` | `13.5.0 → 13.5.1` | 1 | `13.4.2` (affected) | `13.6.0` (resolved_with_pedigree) |
| `CVE-2025-27533` | `org.apache.activemq:activemq-openwire-legacy` | `5.16.7 → 5.16.8` | 8 | `5.16.6` (affected) | `5.17.0` (affected) |
| `CVE-2026-46718` | `org.apache.calcite:calcite-core` | `1.41.0 → 1.42.0` | 19 | `1.40.0` (affected) | `—` (—) |
| `CVE-2006-7217` | `org.apache.derby:derby` | `10.1.3.1 → 10.2.1.6` | 4 | `—` (—) | `—` (—) |
| `CVE-2022-25167` | `org.apache.flume.flume-ng-sources:flume-jms-source` | `1.9.0 → 1.10.0` | 2 | `1.8.0` (affected) | `1.10.1` (resolved_with_pedigree) |
| `CVE-2024-27348` | `org.apache.hugegraph:hugegraph-api` | `1.2.0 → 1.3.0` | 6 | `1.0.0` (affected) | `1.5.0` (resolved_with_pedigree) |
| `CVE-2018-17194` | `org.apache.nifi:nifi-framework-cluster` | `1.7.1 → 1.8.0` | 3 | `1.7.0` (affected) | `1.9.0` (resolved_with_pedigree) |
| `CVE-2025-27017` | `org.apache.nifi:nifi-mongodb-services` | `2.2.0 → 2.3.0` | 5 | `2.1.0` (affected) | `2.4.0` (resolved_with_pedigree) |
| `CVE-2013-1768` | `org.apache.openjpa:openjpa` | `1.2.2 → 1.2.3` | 3 | `1.2.1` (affected) | `2.0.0-beta` (affected) |
