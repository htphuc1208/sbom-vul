# SBOM Studio · lõi v5.1.2

Ứng dụng web cục bộ để kiểm định và khôi phục SBOM CycloneDX cho Java JAR, gồm Spring Boot JAR. Studio đối chiếu bytecode để kiểm tra lỗ hổng, phân tích đường gọi tĩnh và xuất VEX hoặc SARIF. OSV-Scanner, Trivy và Grype quét SBOM trước và sau khôi phục bằng dữ liệu cục bộ.

## Chạy app

Từ thư mục gốc của repo, dùng Python 3.12 trên Linux. Cài scanner và cơ sở dữ liệu ở lần thiết lập đầu tiên.

```bash
python3.12 -m venv .studio-venv
.studio-venv/bin/python -m pip install -r studio/requirements.txt
.studio-venv/bin/python -m studio.bootstrap --osv --scanners
```

Nếu đã chuẩn bị các JAR tham chiếu của pilot và chưa có chỉ mục `norm`, dựng chỉ mục từ dữ liệu cục bộ. Studio ưu tiên `norm_watchlist_prod.db` nếu có trong `.studio-data/runtime/references/`.

```bash
.studio-venv/bin/python -m sbom_recovery.cli build-watchlist --from-local-refs --offline --out .studio-data/runtime/references/norm_watchlist.db
```

Khởi động Studio trực tiếp hoặc qua Docker:

```bash
# Chạy cục bộ (loopback 127.0.0.1:8765)
.studio-venv/bin/python -m studio

# Hoặc triển khai bằng Docker (tự động mount .studio-data/ gồm DB và scanner cục bộ)
docker compose up --build
```

Mở **Projects** để tạo project và release, rồi nộp CycloneDX JSON, `.jar` hoặc cả hai trong **New Analysis**. **Chỉ kiểm định** rà soát schema, định danh và liên kết phụ thuộc trong SBOM. **Kiểm định và khôi phục** còn đưa ra đề xuất thêm hoặc sửa thành phần. Với JAR-only, Studio dựng danh sách thành phần từ JAR. [Mở Studio](http://127.0.0.1:8765)

## Cấu hình phân tích

- **Động cơ phân tích JAR.** `norm` đọc và chuẩn hóa `.class` bằng Python rồi đối chiếu kho tham chiếu SQLite. `raw` lấy fingerprint class bằng Unshade. `jnorm` chuẩn hóa Jimple trước khi tạo fingerprint. Cả ba dùng matcher Origin-Aware v5, xét các phiên bản theo từng `groupId:artifactId`. `raw` và `jnorm` cần Docker và runtime được nhập qua `studio.bootstrap --java-from-pilot`.
- **Duyệt đề xuất.** Duyệt thủ công trong Recovery cho phép chấp nhận, sửa phiên bản, từ chối hoặc hoãn. Chế độ tự động yêu cầu duy nhất một ứng viên tin cậy cao. Với đề xuất từ bytecode, version phải được xác nhận bằng metadata trong JAR hoặc checksum toàn JAR khớp bản tham chiếu. Version mâu thuẫn với metadata được giữ để người dùng rà soát.
- **Chính sách xuất.** P1 chọn đại diện nhóm có nhiều cảnh báo nhất. P2 xuất đại diện của từng nhóm version có cùng tập cảnh báo. P3 giữ một đại diện, thêm bằng chứng định danh và thông tin bản vá khi có. P4 thêm VEX dựa trên bằng chứng. Version đã chấp nhận hoặc sửa được dùng nhất quán trong SBOM xuất và kết quả quét lại.
- **Kiểm tra Maven Central (Tier B).** Mặc định tắt. Khi bật, Studio xác minh tọa độ đã khai báo, có thể tra SHA-1 để định danh JAR ngoài, và cho phép tìm thêm bằng chứng bản vá qua mạng. [Tra cứu Maven Central](https://central.sonatype.org/search/rest-api-guide/)

Settings hiển thị lõi và kho tham chiếu đang dùng. Overview và Recovery hiển thị thông tin của lượt đang xem. History giữ cả lượt mới và lượt lưu trước khi có thông tin phiên bản lõi. Với CI/CD, xem CLI `sbom-proof`. [README gốc](../README.md)

## Đầu ra và công cụ rà soát

- **Nhận dạng gói phân phối ngoài (`sbom_recovery.outer_identity`).** Studio đọc `pom.properties`, `pom.xml`, `MANIFEST.MF`, `META-INF/DEPENDENCIES` và các JAR lồng để tìm bằng chứng về tọa độ và cách đóng gói.
- **Bằng chứng mức Method + Reachability tĩnh + On-Demand OSV (`sbom_recovery.method_evidence`, `reachability`, `ondemand`):**
  - Đánh giá per-class-copy fail-safe (bản lỗi thắng nếu fat JAR chứa nhiều bản sao), có guard `is_serializable` và obfuscation.
  - Gắn trạng thái Reachability tĩnh (`REACHABLE`, `REACHABLE_REFLECTION`, `LIBRARY_API_EXPOSED`, `UNREACHABLE_STATIC`) cho từng CVE.
  - Hỗ trợ phân giải **on-demand** các CVE ngoài tập mẫu thông qua `OSV → .patch → Maven Central`.
- **Xuất chuẩn CycloneDX 1.6 + Companion VEX + SARIF 2.1.0 (`sbom_recovery.emitter`):**
  - CycloneDX 1.6 (`*.cdx.json`, kiểm định qua JSON Schema trong `studio/schemas/`).
  - CycloneDX VEX rời (`*.vex.cdx.json` dùng BOM-Link cho **Trivy**).
  - OpenVEX v0.2.0 (`*.openvex.json` có `products[].subcomponents` cho **Grype**).
  - `osv-scanner.toml` (`[[IgnoredVulns]]` có guard chống xung đột nhiều phiên bản cùng GA cho **OSV-Scanner**).
  - **SARIF 2.1.0** (`/api/v1/analyses/{id}/exports/sarif`) tương thích GitHub Code Scanning.
- **Đối chiếu SBOM & Quét lỗ hổng Trước / Sau (`#before-after`):** Tự động dựng SBOM trước khi khôi phục (giữ nguyên SBOM tải lên hoặc tạo SBOM *metadata-only* cho JAR-only) và chạy đồng thời **OSV-Scanner / Trivy / Grype** trên cả SBOM trước và sau khi khôi phục + VEX; hiển thị 2 cột song song component, danh sách CVE mới phát hiện (cứu FN), CVE đã lọc nhờ VEX (giảm FP), và trình xem JSON Trước / Sau trực tiếp (`/api/v1/analyses/{id}/sbom-diff`, xuất `cyclonedx-before`).
- **Khám phá cấu trúc thư mục JAR trực tiếp (`#jar-explorer` & xem trước khi tải tệp):** Duyệt cây thư mục JAR không cần giải nén (`POST /api/v1/inspect-jar-tree`, `GET /api/v1/analyses/{id}/jar-tree`, `/jar-entry`), lọc nhanh `META-INF` / `Relocated` / `.class` / `Nested JAR`, đọc trực tiếp `MANIFEST.MF`, `pom.properties` và giải mã bytecode `.class` (phiên bản JDK, package bị relocate, danh sách method & hash chuẩn hóa).
- **Multi-Scanner Offline:** OSV-Scanner 2.7.1, Trivy 0.76.2 và Grype 0.122.1 chạy offline với DB cục bộ kiểm tra SHA-256.
- **Research Lab** hiển thị đầy đủ 7 bộ thực nghiệm đã đóng băng trong repo:
  - `census-v51`: Khảo sát thực địa `v5.1` (Watchlist Prod 4.985 JARs + 1.000 unseen OSV CVEs + 34 cặp Debian backport + 246 Maven Uber-JARs + kiểm toán 21 Official Docker Images).
  - `vul4j-sota`: Đối đầu trực diện SOTA trên Vul4J Full (`42` CVE × `4` điều kiện gồm ProGuard 7.10.0 = `311` nhị phân, so với `Jaralyzer-CPG`, `PPT4J`, `jNorm`).
  - `blind-v5`: Frozen Blind Test (`17` JAR chưa thấy, `0%` trùng SHA-256) trên OSV / Trivy / Grype.
  - `real-e2e`: Strict Zero-Oracle E2E trên 79 JAR Zero-Leakage kèm phân tách 3 split độc lập (`real_new`, `synthetic_shade`, `heldout_overlap`).
  - `heldout-e2e`: Strict Zero-Oracle E2E trên 30 JAR + held-back 16 phiên bản.
  - `ondemand-scale`: Đánh giá tự động hóa 120 CVE Maven thật trên 111 thư viện.
  - `pilot-ablation`: Ablation công bằng 2×2 với Unshade (`binary` & `source` truth).

## Kiểm thử

```bash
.studio-venv/bin/python -m unittest discover -s studio/tests -v
```

Các API cục bộ và schema request được trình bày tại [OpenAPI](http://127.0.0.1:8765/docs).
