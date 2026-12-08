# SBOM Studio (v3)

App cục bộ cho khôi phục SBOM (+ VEX + Reachability + SARIF 2.1.0) từ Java JAR/WAR/Spring Boot bằng lõi **bytecode chuẩn hóa thuần Python (không cần Docker/JDK)** và đánh giá end-to-end qua nhiều vulnerability scanner thật (**OSV-Scanner**, **Trivy**, **Grype**).

## Chạy app

Từ thư mục gốc của repo, dùng Python 3.12 trên Linux:

```bash
python3 -m venv .studio-venv
.studio-venv/bin/python -m pip install -r studio/requirements.txt
.studio-venv/bin/python -m studio.bootstrap --osv --scanners --java-from-pilot --tier all
.studio-venv/bin/python -m studio
```

Mở [http://127.0.0.1:8765](http://127.0.0.1:8765). Vào **New Analysis**, tạo project và release, chọn engine mặc định **`norm` (Pure-Python Normalized Bytecode — không cần Docker)**, chọn **chính sách xuất SBOM/VEX** (`P1_conservative`..`P4_representative_vex`) và các **scanner đánh giá**, rồi nộp tệp CycloneDX JSON hoặc Java JAR/WAR.

Nếu cần chạy trong CI/CD không qua giao diện web, xem CLI **`sbom-proof`** ở [README gốc](../README.md).

## Tính năng & Tài nguyên v3

- **Động cơ Bytecode Chuẩn hóa thuần Python (`norm`, mặc định — không cần Docker/JDK):** dùng `sbom_recovery.bytecode` đọc trực tiếp `.class` (kể cả `BOOT-INF/lib/*.jar` và `META-INF/versions/*`), so khớp trên chỉ mục SQLite `norm_watchlist.db` (~400 ms nạp, 0 phụ thuộc JVM/Docker). Vẫn hỗ trợ tùy chọn `raw` và `jnorm` khi có Docker.
- **Nhận dạng gói phân phối ngoài trung thực (`sbom_recovery.outer_identity`):** đọc dấu vết build nội tại (`pom.properties`, `pom.xml`, `MANIFEST.MF`, `META-INF/DEPENDENCIES`, `BOOT-INF/lib/*.jar`, `<relocations>`), không tự bịa GAV khi không có bằng chứng xác thực.
- **Per-GA Scoped + `origin5` Matcher (`sbom_recovery.matcher`):** chống wrapper che khuất upstream, có **Relocation-Prefix Coherence**, **Core-vs-Relocated Balance Guard**, và **Automatic Container Suppression**; phân loại ứng viên theo **Lớp tương đương Advisory** (`SINGLETON`, `ADVISORY_EQUIVALENT`, `ADVISORY_AMBIGUOUS`).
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
- **Research Lab:** hiển thị trực tiếp 4 bộ thí nghiệm v3:
  - `pilot-ablation`: Ablation công bằng 2×2 với Unshade (`binary` & `source` truth).
  - `e2e-heldout`: Strict Zero-Oracle E2E trên 30 JAR + held-back 16 phiên bản.
  - `e2e-real`: Strict Zero-Oracle E2E trên 79 JAR Zero-Leakage kèm phân tách 3 split độc lập (`real_new`, `synthetic_shade`, `heldout_overlap`).
  - `ondemand-scale`: Đánh giá tự động hóa 120 CVE Maven thật trên 111 thư viện.

## Kiểm thử

```bash
.studio-venv/bin/python -m unittest discover -s studio/tests -v
```

Các API cục bộ và schema request được trình bày tại [OpenAPI](http://127.0.0.1:8765/docs).
