# SBOM Studio

App cục bộ cho kiểm định và khôi phục CycloneDX JSON, Java JAR và so sánh advisory Maven.

## Chạy app

Từ thư mục gốc của repo, dùng Python 3.12 trên Linux.

```bash
python3 -m venv .studio-venv
.studio-venv/bin/python -m pip install -r studio/requirements.txt
.studio-venv/bin/python -m studio.bootstrap --osv
.studio-venv/bin/python -m studio
```

Mở [http://127.0.0.1:8765](http://127.0.0.1:8765). Vào **New Analysis**, tạo
project và release, rồi nộp tệp. Nút **Tải bộ mẫu CycloneDX** cung cấp một SBOM
để thử với dữ liệu OSV thật.

## Tài nguyên dùng khi phân tích

- CycloneDX 1.4–1.7 có schema JSON đóng gói trong `studio/schemas/`.
- OSV-Scanner 2.7.1 chạy offline. App lưu snapshot Maven và binary theo SHA-256
  khi tạo lượt phân tích. Chạy lại lệnh bootstrap để cài snapshot mới cho các
  lượt sau.
- Hai chế độ fingerprint đọc kho tham chiếu S1. Nếu máy đã chuẩn bị pilot theo
  [hướng dẫn của repo](../README.md), chạy lệnh dưới để sao chép các tài nguyên
  đã dựng vào workspace của app. App lưu metadata JAR và trạng thái rõ ràng khi
  một runtime chưa được cấu hình hoặc một bước fingerprint gặp lỗi.

```bash
.studio-venv/bin/python -m studio.bootstrap --java-from-pilot
```

- Maven Central được bật theo lượt phân tích. Bộ quét advisory truy vấn nội bộ.
- Lưu trữ mặc định nằm ở `.studio-data/`. Đặt `SBOM_STUDIO_DATA` để dùng một
  workspace riêng. Chạy một instance cho mỗi workspace. `--port` đổi cổng local.
- Research Lab chấm lại dữ liệu pilot có nhãn. Advisory recall ở đây dùng proxy
  hiện diện class trong CSV. Settings hiển thị tài nguyên đã cài.

Các API cục bộ và schema request được trình bày tại
[OpenAPI](http://127.0.0.1:8765/docs).
