# recovery_sbom2 — Khôi phục thành phần bị ẩn trong SBOM từ Java bytecode

Hướng nghiên cứu: nhận dạng thư viện + phiên bản bị *rebundle / relocate / minimize / recompile / clone* trong JAR
(những thứ SBOM không khai báo), để cải thiện đánh giá lỗ hổng. Baseline chính: **Unshade**
([arXiv 2601.23020](https://arxiv.org/abs/2601.23020), [stschott/unshade](https://github.com/stschott/unshade)).

## Bước 0 — Pilot kiểm chứng research gap (`pilot/`)

Trả lời câu hỏi ở mục 10 của kế hoạch: *Unshade thất bại ở biến đổi nào, và còn bao nhiêu tín hiệu
hash sau mỗi biến đổi?* Kết quả và diễn giải: [docs/pilot_report.md](docs/pilot_report.md).

```bash
# 1) Unshade (Docker; máy này không có JDK)
git clone https://github.com/stschott/unshade third_party/unshade
cp third_party/unshade/.env.example third_party/unshade/.env   # đặt DB_PASSWORD, thêm dòng HIBERNATE_POOL_SIZE=4
(cd third_party/unshade && docker compose build)

# 2) jNorm (baseline chuẩn hóa). jNorm 2.0.0 cần SootUp 2.0.0-SNAPSHOT: bản 2.0.0 phát hành thì quá cũ, còn 3.0.x
#    thì đã đổi API. Dùng commit develop 4a53a8b182 (2025-09-12, cùng ngày với commit cuối của jNorm).
git clone https://github.com/stschott/jnorm-tool third_party/jnorm-tool
git clone https://github.com/soot-oss/SootUp third_party/sootup && git -C third_party/sootup checkout 4a53a8b182
#    build cả hai trong image unshade-unshade (maven + JDK 17):
#    SootUp: mvn install -DskipTests -pl sootup.core,sootup.java.core,sootup.java.bytecode.frontend,sootup.jimple.frontend,sootup.interceptors -am
#    jNorm:  mvn -DskipTests package

# 3) Pilot: tải artifact từ Maven Central -> dựng biến thể -> hash -> jNorm -> chạy Unshade thật -> phân tích
python3 -I pilot/pilot.py fetch diff build hash jnorm scan
python3 -I pilot/fixclasses.py         # class bản vá theo fix commit (cần kết quả bước hash)
python3 -I pilot/pilot.py analyze

# 4) Tỉ lệ obfuscation trong JAR thật (mục 4.7 của báo cáo; chỉ cần Python, đọc JAR từ xa qua repo1.maven.org)
python3 -I pilot/obfscan.py validate             # kiểm tra bộ phát hiện trên biến thể pilot
python3 -I pilot/obfscan.py sample-popular 700   # mẫu từ top 10.000 package của ecosyste.ms
python3 -I pilot/obfscan.py scan
python3 -I pilot/obfscan.py names                # tên class (chỉ danh mục ZIP) -> tín hiệu "khuôn tên"
python3 -I pilot/obfscan.py aar                  # AAR trong mẫu + đối chứng dương (SDK Android thương mại)
python3 -I pilot/obfscan.py report
# Mẫu ngẫu nhiên đều + fat JAR qua search.maven.org (tuần tự, có cache, dừng khi gặp 403/429):
#   python3 -I pilot/obfscan.py sample 600 300 && python3 -I pilot/obfscan.py scan
```

| File | Nội dung |
|---|---|
| `pilot/libraries.json` | 5 thư viện, bản lỗi / bản vá / các bản lân cận, lớp liên quan CVE (backport) |
| `pilot/pilot.py` | Toàn bộ pipeline: 135 biến thể (shade, tập con, recompile javac/ECJ, ProGuard 7.10.0 shrink/obf/opt, backport), Java chạy trong image `unshade-unshade` |
| `pilot/java/HashDump.java` | Xuất fingerprint từng class bằng chính `JarProcessingServiceImpl.processJar` của Unshade |
| `pilot/java/JNormDump.java` | Fingerprint sau khi chuẩn hóa bằng jNorm (`-o -n -a`): hash của Jimple qualified và unqualified (dùng unqualifier của jNorm) |
| `pilot/fixclasses.py` | Trích class bản vá từ fix commit (Vul4J → Project KB → link OSV → tìm issue key), ghi `results/fix_classes.json`; chạy trước `analyze` |
| `pilot/obfscan.py` | Đo tỉ lệ obfuscation: lấy mẫu (ecosyste.ms hoặc `search.maven.org`), quét JAR/AAR từ xa bằng 3 tín hiệu (tên class, tên member, khuôn tên), ghi `results/obfuscation_prevalence.md` |
| `pilot/unshade-compose.override.yml` | Sửa mount volume cho `postgres:18` (compose gốc của Unshade không chạy được) |
| `pilot/results/` | `variants.csv`, `containment.csv`, `summary.md`, `class_diff.md` |
