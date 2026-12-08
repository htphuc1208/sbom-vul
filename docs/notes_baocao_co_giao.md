# Ghi chú chuẩn hóa nội dung báo cáo (Hỏi – Đáp với Cô giáo)

> File này lưu lại các ý đã chốt sau mỗi câu hỏi, được chỉnh sửa lại theo đúng mã nguồn (`sbom_recovery/`) và kết quả thực nghiệm, để dùng làm khung cho bản báo cáo chính.

---

## 1. Tổng quan đề tài & Vấn đề giải quyết

### Cách diễn đạt chuẩn (ngắn gọn, dễ hiểu khi trình bày)

Trong quy trình bảo mật phần mềm Java hiện nay, các công cụ tạo **SBOM** (như Syft) và quét lỗ hổng **CVE** (như OSV-Scanner, Trivy, Grype) chủ yếu đọc **thông tin khai báo (metadata)** bên trong file JAR (như `pom.xml`, `pom.properties`, `MANIFEST.MF`) để liệt kê tên và phiên bản thư viện, rồi tra cứu phiên bản đó trong cơ sở dữ liệu lỗ hổng.

Cách làm truyền thống này gặp **2 lỗ hổng lớn ngoài thực tế**:

1. **Bỏ sót thư viện bị ẩn → Bỏ lọt lỗ hổng (False Negative):**
   Nhiều dự án Java (theo khảo sát thực tế, hơn 34% dự án có phụ thuộc ngầm và gần 50% dự án Maven phổ biến có thư viện chứa lỗ hổng bị đóng gói ẩn) sử dụng cơ chế đóng gói gộp (*fat/shaded JAR*) hoặc đổi tên package (*relocation*). Khi đó, file metadata riêng của thư viện con thường bị mất hoặc bị thay đổi, khiến công cụ quét truyền thống không thấy thư viện đó và bỏ lọt CVE. Ngoài ra, nếu thư viện còn bị cắt bớt class (*shrinking*) hoặc biên dịch lại (*recompiling*), ngay cả các công cụ đối chiếu mã máy theo kiểu so hash nguyên bản cũng bị trượt.
2. **Bị đánh lừa bởi số phiên bản (*backport*) → Báo nhầm / Cảnh báo giả (False Positive):**
   Ngay cả khi có đúng tên và số phiên bản, nhiều bản phân phối (ví dụ Debian) thường ghép bản vá bảo mật ngược vào phiên bản cũ (*backport*) nhưng giữ nguyên số phiên bản cũ trong metadata (ví dụ `jackson-databind 2.12.1`). Công cụ quét chỉ tra bảng phiên bản sẽ báo nhầm là vẫn dính lỗ hổng dù mã bên trong thực tế đã được vá.

### Giải pháp & Đầu ra của hệ thống

Hệ thống phân tích trực tiếp **Java bytecode** (các file `.class` bên trong JAR/WAR) để giải quyết nối tiếp 2 bài toán:

1. **Khôi phục thành phần ẩn:** Tự động phát hiện và khôi phục các thư viện bên thứ ba bị gộp/đổi tên package ngay từ file artifact (không bắt buộc phải có sẵn SBOM ban đầu).
2. **Xác minh lỗ hổng ở mức hàm (*method-level*):** Kiểm tra trực tiếp bytecode của các hàm liên quan đến bản vá để kết luận CVE thực sự **còn lỗi**, **đã vá**, hay **chưa đủ bằng chứng** (kết hợp phân tích đồ thị gọi hàm tĩnh — *reachability* — để biết hàm lỗi có đường gọi tới hay không).

**Đầu ra:** Một **SBOM hoàn chỉnh hơn** (CycloneDX 1.6) đi kèm các **tài liệu miễn trừ VEX** đúng định dạng từng công cụ quét công nghiệp đọc được (CycloneDX VEX cho Trivy, OpenVEX cho Grype, `osv-scanner.toml` cho OSV-Scanner) và báo cáo **SARIF 2.1.0**, giúp giảm đồng thời cả **bỏ sót (FN)** lẫn **cảnh báo giả (FP)**.

---
