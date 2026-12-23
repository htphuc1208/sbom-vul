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

Mở [Studio](http://127.0.0.1:8765), thả tệp `.jar` hoặc `.war` vào trang **Kiểm tra JAR** và bấm **Kiểm tra**. Có thể thêm SBOM CycloneDX có sẵn. Cách đọc kết quả và các quy tắc an toàn của danh sách cảnh báo: [ui/README.md](../ui/README.md).

## Cấu hình phân tích

- **Động cơ phân tích JAR.** `norm` đọc và chuẩn hóa `.class` bằng Python rồi đối chiếu kho tham chiếu SQLite. `raw` lấy fingerprint class bằng Unshade. `jnorm` chuẩn hóa Jimple trước khi tạo fingerprint. Cả ba dùng matcher Origin-Aware v5, xét các phiên bản theo từng `groupId:artifactId`. `raw` và `jnorm` cần Docker và runtime được nhập qua `studio.bootstrap --java-from-pilot`.
- **Chọn phiên bản.** Phiên bản JAR tự khai báo được ưu tiên hơn phiên bản đoán từ fingerprint. Các bản đóng gói khác của cùng thư viện (ví dụ `bcprov-jdk14` và `bcprov-jdk18on`) được gom về một đại diện.
- **Duyệt.** `POST /api/v1/analyses/{id}/decisions` ghi nhiều quyết định một lần: chấp nhận, sửa phiên bản hoặc loại thư viện; bỏ qua (cần lý do và kết luận đã vá hoặc không có mã lỗi) hoặc giữ cảnh báo. Sau mỗi quyết định, chỉ thư viện bị đổi mới phải so sánh lại mã. Chế độ tự động yêu cầu duy nhất một ứng viên tin cậy cao. Với đề xuất từ bytecode, version phải được xác nhận bằng metadata trong JAR hoặc checksum toàn JAR khớp bản tham chiếu. Version mâu thuẫn với metadata được giữ để người dùng rà soát.
- **Chính sách xuất.** P1 chọn đại diện nhóm có nhiều cảnh báo nhất. P2 xuất đại diện của từng nhóm version có cùng tập cảnh báo. P3 giữ một đại diện, thêm bằng chứng định danh và thông tin bản vá khi có. P4 thêm VEX dựa trên bằng chứng. Version đã chấp nhận hoặc sửa được dùng nhất quán trong SBOM xuất và kết quả quét lại.
- **Kiểm tra Maven Central (Tier B).** Mặc định tắt. Khi bật, Studio xác minh tọa độ đã khai báo, có thể tra SHA-1 để định danh JAR ngoài, và cho phép tìm thêm bằng chứng bản vá qua mạng. [Tra cứu Maven Central](https://central.sonatype.org/search/rest-api-guide/)

Lượt chạy do phiên bản cũ tạo ra vẫn mở được; bấm **Chạy lại** để tính bằng phiên bản hiện tại, các quyết định đã có được giữ. Với CI/CD, xem CLI `sbom-proof`. [README gốc](../README.md)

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
- **Đối chiếu SBOM & Quét lỗ hổng Trước / Sau (API):** Tự động dựng SBOM trước khi khôi phục (giữ nguyên SBOM tải lên hoặc tạo SBOM *metadata-only* cho JAR-only) và chạy đồng thời **OSV-Scanner / Trivy / Grype** trên cả SBOM trước và sau khi khôi phục + VEX (`/api/v1/analyses/{id}/sbom-diff`, xuất `cyclonedx-before`).
- **Khám phá cấu trúc thư mục JAR (API, không có trong giao diện):** Duyệt cây thư mục JAR không cần giải nén (`POST /api/v1/inspect-jar-tree`, `GET /api/v1/analyses/{id}/jar-tree`, `/jar-entry`), lọc nhanh `META-INF` / `Relocated` / `.class` / `Nested JAR`, đọc trực tiếp `MANIFEST.MF`, `pom.properties` và giải mã bytecode `.class` (phiên bản JDK, package bị relocate, danh sách method & hash chuẩn hóa).
- **Multi-Scanner Offline:** OSV-Scanner 2.7.1, Trivy 0.76.2 và Grype 0.122.1 chạy offline với DB cục bộ kiểm tra SHA-256.
- **Số liệu thực nghiệm (API `/api/v1/research/suites`, không có trong giao diện)** gồm 7 bộ của đợt đo v5.1 lưu trong repo. **Đây là số cũ**; số hiện hành ở [README chính](../README.md#kết-quả-thực-nghiệm):
  - `census-v51`: Khảo sát thực địa `v5.1` (Watchlist Prod 4.985 JARs + 1.000 unseen OSV CVEs + 34 cặp Debian backport + 246 Maven Uber-JARs + kiểm toán 21 Official Docker Images).
  - `vul4j-sota`: Đối đầu trực diện SOTA trên Vul4J Full (`42` CVE × `4` điều kiện gồm ProGuard 7.10.0 = `311` nhị phân, so với `Jaralyzer-CPG`, `PPT4J`, `jNorm`).
  - `blind-v5`: Frozen Blind Test (`17` JAR chưa thấy, `0%` trùng SHA-256) trên OSV / Trivy / Grype.
  - `real-e2e`: E2E trên 79 JAR (cho trước CVE, không trùng tệp với kho mẫu) kèm phân tách 3 split độc lập (`real_new`, `synthetic_shade`, `heldout_overlap`).
  - `heldout-e2e`: E2E trên 30 JAR (cho trước CVE) + held-back 16 phiên bản.
  - `ondemand-scale`: Đánh giá tự động hóa 120 CVE Maven thật trên 111 thư viện.
  - `pilot-ablation`: Ablation công bằng 2×2 với Unshade (`binary` & `source` truth).

## Kiểm thử

```bash
.studio-venv/bin/python -m unittest discover -s studio/tests -v
```

Các API cục bộ và schema request được trình bày tại [OpenAPI](http://127.0.0.1:8765/docs).
