# Khảo sát pipeline: phần dùng lại công nghệ/paper có sẵn và phần của đồ án

Ngày khảo sát: 2026-12-21. Nguồn: đọc trực tiếp `sbom_recovery/*.py`, `studio/*.py`, `ui/*.js`, `pilot/heldout_cases.json`, `docs/v5_methodology_and_eval.md`, `Tài liệu/DANH_MUC.md`, và một lượt chạy thật CLI trên q07/q27/q28 (mục 4).

Ba mức phân loại dùng trong bảng:

- **Dùng nguyên**: gọi công cụ, thư viện, dịch vụ hoặc chuẩn định dạng có sẵn, không sửa.
- **Mượn ý tưởng/tham số**: thuật toán hoặc tham số lấy từ paper, code viết lại bằng Python trong repo.
- **Của đồ án**: thiết kế và code do đồ án tự làm; đây là phần cần xác nhận kết quả định tính.

## 1. Từng chặng của pipeline

| # | Chặng | Code đang chạy | Dùng nguyên | Mượn ý tưởng/tham số | Của đồ án |
|---|---|---|---|---|---|
| 0 | Đọc archive (JAR/WAR/Spring Boot, JAR lồng) | `bytecode.iter_jar_classes` | `zipfile` (stdlib) | Cách duyệt giống Java cataloger của Syft/Trivy | Giới hạn chống zip-bomb, gom lớp từ `BOOT-INF/lib`, `META-INF/versions` |
| 1 | Danh tính gói ngoài (pom.properties, MANIFEST, pom.xml) | `outer_identity.inspect_outer_identity` | Metadata chuẩn Maven/OSGi; Tier B gọi `search.maven.org` theo SHA-1 (tắt mặc định) | Cùng tín hiệu Syft dùng | Tách Tier A (nội tại) và Tier B (tra ngoài), đọc `<relocations>` của shade |
| 2 | Parse class file | `bytecode.parse_classfile` | — | Đặc tả JVM (JVMS) | Parser thuần Python, không cần JDK |
| 3 | Chuẩn hóa bytecode (PyNorm v5) | `bytecode._peephole_normalize`, `unq_name`, `unq_desc` | — | Bỏ package (unqualify) như Unshade (arXiv 2026) và jNorm-unqualifier; các quy tắc N0–N14 và Step 4 (đổi tên biến cục bộ) là tập con catalog jNorm (ECOOP 2024) | Chọn tập con giữ `checkcast` (tránh xóa dấu vết bản vá kiểu N16), đọc recipe `BootstrapMethods` cho N12, cài bằng Python |
| 4 | Phát hiện obfuscation | `bytecode.detect_obfuscation` | — | Bối cảnh: LibID, ATVHunter xử lý obfuscation theo cách khác | Kiểm định Binomial một phía, hiệu chỉnh trên 523 JAR sạch, Bonferroni theo package |
| 5 | Kho tham chiếu + so khớp nguồn gốc | `matcher.SQLiteReferenceIndex.match_origin_aware`, `pilot/build_prod_watchlist.py` | SQLite | CENTRIS (ICSE 2021): tách mã gốc/mã mượn theo thời điểm phát hành (Axiom 3), ngưỡng θ = 0.10; trọng số IDF (IR cổ điển); `MIN_MATCH = 3` cùng họ Unshade/CENTRIS | Axiom 1 (DAG phụ thuộc POM), Axiom 2 (đồng cấu hậu tố package), Axiom 2b (sở hữu namespace JLS §6.1), Axiom 4 (parsimony), kiểm tra nhất quán tiền tố relocation, prior namespace lấy từ OSV, chỉ mục trên đĩa |
| 6 | Tập version hòa điểm | `RecoveredComponent.candidate_versions`; `assessment.annotate_advisory_equivalence` | — | TIVER (ICSE 2025): giữ tập version thay vì ép một bản | Lớp tương đương theo advisory, chọn bản đại diện |
| 7 | Hồ sơ bản vá (chữ ký method) | Curated: `studio/bootstrap._build_method_forms`; on-demand: `ondemand.OnDemandMethodVerifier` | Dữ liệu OSV `all.zip`, GHSA/NVD; patch từ GitHub; JAR từ `repo1.maven.org`; thư viện `tree-sitter-java` | Fix commit theo hướng Project KB (MSR 2019) và Eclipse Steady; bộ lọc ngữ nghĩa PPT4J Algorithm 1 (ICSE 2024) | Phân giải ranh giới nhiều nhánh `major.minor`, sinh chữ ký raw/norm/triplet từ cặp JAR trước/sau |
| 8 | Verdict mức method | `method_evidence.BytecodeMethodEvidenceProvider.evaluate_form` | — | So hash method như baseline jNorm/PPT4J; triplet CFG/DFG theo VGraph (EuroS&P 2020) và Jaralyzer (ICSE 2026); ngưỡng class-context θ_cc = 0.30 của Jaralyzer §III-C | Điểm có dấu S ∈ [−1, 1] với dải từ chối τ, ưu tiên bằng chứng trực tiếp, gộp theo từng bản sao (bản nào còn lỗi thì JAR còn lỗi), tầng bằng chứng, chặn kết luận "vắng lớp" khi JAR bị obfuscate |
| 9 | Reachability | `reachability.analyze_reachability` | — | CHA (Dean et al., ECOOP 1995); phân loại Type 1/2/3 của Rasheed et al. (arXiv 2026); hướng Eclipse Steady | Cài CHA thuần Python với descriptor đầy đủ, nhãn `LIBRARY_API_EXPOSED` |
| 10 | Xuất SBOM/VEX | `emitter.emit_bundle`, `emitter.emit_sarif` | Chuẩn CycloneDX 1.6, CycloneDX VEX, OpenVEX, cấu hình TOML của OSV-Scanner, SARIF 2.1.0; thư viện `packageurl-python` | Rasheed 2026: scanner không đọc `pedigree.variants` nên phải xuất VEX rời cho từng scanner | Chính sách P4 (bản đại diện + pedigree + VEX rời từng scanner), chốt an toàn khi nhiều bản sao cùng PURL |
| 11 | Quét bằng scanner | `scanners.TrivyAdapter`, `GrypeAdapter`, `OSVScannerAdapter` | Trivy, Grype, OSV-Scanner (DB offline); Syft chỉ là baseline | — | Adapter gọi offline, chạy hai lượt có/không VEX |
| 12 | Studio | `studio/server.py`, `ui/` | FastAPI, SQLite | — | Luồng đề xuất → duyệt → xuất, so sánh trước/sau |

## 2. Baseline đang nằm trong repo (không thuộc pipeline của đồ án)

| Baseline | Nơi chạy | Nguồn |
|---|---|---|
| Engine `raw` trong Studio | Docker chạy `HashDump` của `unshade-cli` | Unshade (arXiv 2026) |
| Engine `jnorm` trong Studio | Docker chạy `JNormDump` của `jnorm-tool` | jNorm (ECOOP 2024) |
| `match_exact_unshade`, `match_centris_birthtime`, `match_greedy_origin5`, `match_scoped_origin5` | `sbom_recovery/baselines.py` | Unshade, CENTRIS, hai bản cũ của đồ án |
| PPT4J, Jaralyzer-CPG (SootUp), jNorm method-hash | `pilot/` (Docker + JDK 17) | ICSE 2024, ICSE 2026, ECOOP 2024 |
| Chính sách P1–P3 | `emitter.py` | Biến thể ablation của đồ án; P4 mới là đầu ra của pipeline |

Kết luận cho Studio: form Phân tích mới chỉ giữ engine `norm` và chính sách P4. Engine `raw`/`jnorm` và P1–P3 là baseline/ablation nên chỉ còn trong CLI, `pilot/` và backend (API vẫn nhận tham số cũ).

## 3. Pipeline của đồ án cần xác nhận định tính

Trang Kết quả của Studio tách bốn bước. Bước 1–3 là pipeline của đồ án, bước 4 là phản ứng của công cụ có sẵn:

1. **Trong JAR có gì** (chặng 0–4): lớp nào, nằm ở JAR lồng nào, tên trước/sau khi bỏ package, hash raw/norm, kết quả detector obfuscation.
2. **Vì sao nhận diện thư viện này** (chặng 5–6): số lớp khớp, số lớp tham chiếu, C_origin, ngưỡng thật trong code, toàn bộ version hòa điểm, lớp làm bằng chứng nối về bước 1.
3. **Vì sao ra verdict** (chặng 7–9): nguồn hồ sơ vá, cặp tham chiếu, từng method + descriptor + bản sao + hash quan sát, phía khớp, luật đã kích hoạt, reachability.
4. **Scanner thay đổi gì** (chặng 10–11): A (đầu vào gốc), B (SBOM bổ sung, chưa VEX), C (B + VEX/config đã duyệt), kèm lệnh, phiên bản, DB và raw output.

Mỗi bước trên UI có nhãn "Pipeline đồ án" hoặc "Công cụ có sẵn", kèm dòng nguồn ý tưởng lấy từ bảng mục 1.

## 4. Ma trận kiểm kê bằng chứng (theo yêu cầu của plan)

Trạng thái: **[1]** đã chạy và có bằng chứng · **[2]** có logic nhưng chưa xuất bằng chứng · **[3]** có công cụ/thư viện tương thích cần nối · **[4]** chưa tìm thấy hỗ trợ.

| Chức năng | Module/hàm đang dùng | Dữ liệu trung gian thực có | Trạng thái trước khi sửa | Thay đổi tối thiểu | Fixture/test |
|---|---|---|---|---|---|
| 1a Đọc bytecode | `analyze_jar`, `iter_jar_classes` | `total_classes`, `parse_errors`, `nested_jars_scanned/truncated`, `ClassInfo.origin` | [2] chỉ trong bộ nhớ | Ghi vào trace bước 1 | q07 (2988 lớp), q28 |
| 1b Relocation | `parse_classfile` → `internal_name`, `raw_desc`, `desc`, `raw_hash`, `norm_hash`, `norm_class_hash` | Có đủ cho mọi lớp | [2] | Trace lấy đúng trường parser trả, cộng token chuẩn hóa của một method (`parse_classfile(keep_tokens=True)`) | Lớp relocate trong q07 |
| 1c Khác biệt JDK | `_peephole_normalize` (N0–N14, Step 4) | Không ghi quy tắc nào đã kích hoạt trên từng method | [2] cho quy tắc, [4] cho fixture demo | Chỉ ghi tên các quy tắc có trong code. Số liệu xuyên JDK để ở `docs/v5_methodology_and_eval.md` §2.2, không trình bày như kết quả live | Chưa có cặp biên dịch trong demo |
| 1d Obfuscation | `detect_obfuscation` | `obfuscated`, `reason`, `stats` (p-value, số lớp, package) | [2] | Ghi nguyên `stats` | q07, q28 (không obfuscate) |
| 2a So khớp | `SQLiteReferenceIndex.match_origin_aware` | `matched_classes`, `reference_classes`, `containment` (C_origin có IDF), `relocation_rule`; ngưỡng `MIN_MATCH = 3`, `MIN_CONTAIN = 0.10` khớp tài liệu | [1] một phần (CLI in `216/219`) | Ghi ngưỡng đọc từ hằng số, tổng trọng số IDF lớp gốc của bản tham chiếu (`refs` trong DB). Tử số có trọng số không được lưu, nên ghi "chưa xuất" | q07 → netty-codec-http2 |
| 2b Mã gốc/mã nhúng | Index: `ref_hashes.is_origin`, `refs.deps`, `refs.release_ts` | Dữ liệu lúc dựng kho | [2] cho dữ liệu kho, [4] cho lý do loại ứng viên lúc quét | Hiển thị release_ts, deps, số lớp gốc của từng version ứng viên. Ghi rõ "lượt quét không lưu ứng viên bị loại" | q07 |
| 2c Version hòa điểm | `candidate_versions` | Đủ tập | [1] | Giữ nguyên, hiển thị đủ | q27/q28: `2.12.1` |
| 3a Hồ sơ vá | Curated: `pilot/heldout_cases.json` + `heldout_lock.json`; on-demand: `ResolutionResult`, `forms_cache.db`, `ondemand-cache/` | Curated: fix commit, advisory, danh sách version tham chiếu (không nằm trong `method_forms.json`); on-demand: `commit_urls`, `vuln_versions`, `fixed_versions` | [2] curated, [1] on-demand | Thêm khóa `provenance` vào `method_forms.json` (form cũ không đổi), kèm SHA-256 của JAR tham chiếu | CVE-2022-42003 (commit `d78d00ee`) |
| 3b Verdict | `evaluate_form`, `_score_single_class` | Chuỗi `matched_methods` không có descriptor và không có đường dẫn JAR lồng | [1] một phần | Ghi `method_trace` có cấu trúc ngay trong `_score_single_class` (logic verdict giữ nguyên) và ghi luật đã kích hoạt | q27 vs q28 |
| 3c Reachability | `analyze_reachability` | `status`, `call_chain` | [1] | Ghi phạm vi phân tích (chỉ JAR đang xét) | q07 `REACHABLE`, q27 `LIBRARY_API_EXPOSED` |
| 4a SBOM/VEX | `emit_bundle` | 6 tệp | [1] | Trace liệt kê tệp thật cùng digest | `--emit-dir` |
| 4b OSV TOML, SARIF | `emit_bundle`, `emit_sarif` | Có | [1] | Như trên | — |
| 4 Lượt quét A/B/C | Studio `evaluate` → `scan_sbom_multi_scanner` (A), `scan_bundle_multi_scanner` (B = `no_vex`, C = `with_vex`) | Danh sách finding | [1] finding, [2] lệnh/phiên bản/DB/raw | Adapter trả thêm `command`, `exit_code`, `input_sha256`, phiên bản, DB, raw JSON. Studio lưu raw vào `.studio-data/runs/<id>/` | q28 (cả ba scanner), một scanner bị tắt |

## 5. Phát hiện trong lúc khảo sát (chưa sửa)

1. **Freeze lõi đã lệch**: `pilot/freeze_v5.py --tag v5.1.2 --verify` báo `sbom_recovery/bytecode.py` khác manifest (`a124d500…` → `caf1267c…`). Bản trong manifest không có trong git (commit `34221e6` đưa vào bản hiện tại). Lượt sửa này còn chạm `method_evidence.py` (thêm trace) và `scanners.py` (thêm lệnh/raw), nên cần phát hành manifest freeze mới nếu muốn giữ cam kết freeze.
2. **`matched_methods` mất descriptor**: trên q28, `_parseFloatPrimitive` xuất hiện hai lần, một lần `fixed(raw)` và một lần `vulnerable(triplet…)`. Đây là hai overload khác descriptor. Verdict vẫn `not_affected` vì bằng chứng exact được ưu tiên hơn triplet trong cùng bản sao. Trace mới ghi descriptor để người xem tự kiểm.
3. **Trạng thái `in_triage` trong finding là chú thích của tool**: `_apply_triage_annotation` sửa `status` của finding scanner theo VEX của tool. Trace tách riêng output gốc của scanner với chú thích này.
4. **Scanner của Studio khác scanner của đợt audit**: Studio dùng Trivy 0.76.2, Grype 0.122.1, OSV-Scanner 2.7.1 (`.studio-data/runtime`); đợt audit 2026-12-20 dùng Trivy 0.77.0, Grype 0.124.0, OSV-Scanner 2.8.0.
5. **"Cả ba 27/34" trong Research Lab** (`census_s2_debian_auto.json`) đo việc scanner quét một SBOM CycloneDX do tool dựng từ `pom.properties`. Khi JAR không có `pom.properties`, tool lấy GA và version upstream từ metadata Debian (`pilot/census_study2_debian_auto.py:282`), nên cả ba scanner nhận cùng tọa độ. Đợt audit 2026-12-20 cho scanner quét thẳng JAR rời: Trivy 24/34, OSV-Scanner 24/34, Grype 27/34. Hai con số đo hai việc khác nhau, nên đều phải ghi kèm phạm vi đo.
6. **Kho tham chiếu thiếu phiên bản**: với nhiều module Netty, kho prod chỉ có 1–3 phiên bản, nên trên q07 bộ so khớp tự đoán sai phiên bản của phần lớn module (`netty-codec-http2` có 18 phiên bản trong kho nên đúng). Studio ưu tiên phiên bản JAR tự khai báo nên không hiện lỗi này, nhưng kho chưa được bổ sung.
7. **Những gì matcher/parser chưa lưu**: tử số có trọng số IDF, ứng viên bị loại và lý do loại (Axiom 1–4), quy tắc chuẩn hóa nào đã chạy trên từng method. Trang bằng chứng ghi rõ các mục này chưa được lưu.
8. **Đường dẫn tuyệt đối trong bằng chứng**: lệnh scanner trong `proof-trace.json` chứa đường dẫn tới binary trên máy. Nên xem lại trước khi gửi tệp này cho người ngoài.
9. **Trivy và VEX `affected`**: `bom.vex.cdx.json` không ghi mục `affected`, để tránh Trivy 0.76.2 lọc nhầm. JAR chỉ có kết luận `affected` (như q27) vì vậy không có tệp này; OpenVEX vẫn có.
