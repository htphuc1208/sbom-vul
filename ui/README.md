# SBOM Studio

Mở [index.html](index.html) trong Chromium hoặc Firefox để xem giao diện cục bộ. Giao diện dùng HTML, CSS và JavaScript thuần.

Bộ mẫu có sbom-only, SBOM + JAR và JAR-only. Vào **New Analysis**, chọn chế độ và bấm **Chạy bộ mẫu**. Trong **Recovery**, mở một đề xuất để xem bằng chứng, so sánh ứng viên, ghi quyết định hoặc hoàn tác. **Vulnerabilities** cho phép chuyển giữa bản xem trước và bản đã duyệt. **Projects**, **Dependencies**, **Remediation**, **History**, **Research Lab** và **Settings** dùng chung workspace mẫu.

Advisory, fingerprint và kết quả thí nghiệm là dữ liệu minh họa. Project, cấu hình, quyết định và lịch sử review lưu trong trình duyệt. Bản nháp chỉ lưu tên tệp và cấu hình. Việc tính fingerprint, quét OSV và xử lý tệp đầu vào cần dịch vụ phân tích.

Để nộp tệp thật, dùng [dịch vụ SBOM Studio](../studio/README.md) và mở ứng dụng
qua địa chỉ loopback của dịch vụ.
