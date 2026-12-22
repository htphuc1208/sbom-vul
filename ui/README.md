# SBOM Studio (giao diện)

Giao diện HTML/CSS/JavaScript thuần (`index.html`, `app.js`, `styles.css`), chỉ chạy khi có dịch vụ cục bộ:

```bash
.studio-venv/bin/python -m studio
```

rồi mở `http://127.0.0.1:8765`. Không có chế độ dữ liệu mẫu.

## Ba trang

- **Kiểm tra JAR**: thả một tệp `.jar` hoặc `.war` rồi bấm Kiểm tra. Không cần tạo project trước. SBOM có sẵn, tra cứu trên mạng, chọn scanner và nơi lưu nằm trong hai mục thu gọn.
- **Kết quả**: một câu tóm tắt, rồi ba thẻ:
  - **Cảnh báo**: chia thành *Cần sửa*, *Cần xem lại* (gom theo lý do chưa kết luận được), *Có thể bỏ qua* và *Đã bỏ qua*. Bấm vào một dòng để xem bằng chứng và hành động.
  - **Thư viện**: xác nhận hoặc loại thư viện tìm được trong mã. Thư viện JAR tự khai báo và các bản đóng gói khác của cùng thư viện được thu gọn.
  - **Bằng chứng kỹ thuật**: bốn bước (JAR chứa gì · vì sao nhận ra thư viện · vì sao kết luận CVE · scanner thay đổi thế nào).
- **Lịch sử**: các lần kiểm tra theo project.

## Quy tắc giữ kết quả đáng tin

Các quy tắc này nằm ở backend (`studio/triage.py`, `studio/domain.py`, `studio/recovery.py`) và được kiểm tra trong `studio/tests/test_triage.py`. Giao diện chỉ hiển thị `view` từ `GET /api/v1/analyses/{id}`.

1. Mọi cảnh báo của scanner đều có trong danh sách. Một cảnh báo chỉ rời danh sách khi có người xác nhận kèm lý do, và chỉ khi mã cho thấy lỗi đã được vá hoặc không có mặt.
2. Nếu kết luận về mã thay đổi sau khi đã bỏ qua, cảnh báo quay lại *Cần xem lại*.
3. Bản *Đã xác nhận* luôn gồm các thư viện JAR tự khai báo trong `pom.properties`, nên không thể ít cảnh báo hơn đầu vào chỉ vì chưa ai duyệt.
4. Phiên bản JAR tự khai báo (`pom.properties`, rồi `META-INF/DEPENDENCIES`) được ưu tiên hơn phiên bản đoán từ mã lớp. Kết quả của bộ so khớp vẫn được giữ trong bằng chứng. Phiên bản lấy từ `META-INF/DEPENDENCIES` vẫn cần người xác nhận.
5. Không đọc được tệp, không nhận ra thư viện hoặc scanner lỗi thì không bao giờ hiển thị thành "không có cảnh báo".

Engine `raw`/`jnorm` và chính sách P1–P3 là baseline, chạy bằng CLI `sbom-proof` hoặc script trong `pilot/`. Số liệu tổng hợp của các đợt đánh giá không hiển thị trong giao diện, xem `pilot/results/`.
