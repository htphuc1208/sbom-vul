# Red Hat: chốt nhãn, giải thích ca bị loại, chấm lại công cụ

Ngày 22/12/2026. Tài liệu này sửa và bổ sung mục 2.4 của [kiem_chung_scanner_2026-12-20.md](kiem_chung_scanner_2026-12-20.md).

## Kết luận

1. Trong 8 ca "có thay đổi", **chỉ 1 ca là vá ngược thật** (`camel-sql`). Trong 58 ca xác định được, 57 cảnh báo là đúng.
2. Tỷ lệ 1/58 **thấp hơn thực tế**, vì các ca bị loại có nhiều Keycloak, nơi Red Hat hay vá ngược. Tính trên cả mẫu, cảnh báo sai nằm trong khoảng **2% đến 10%**.
3. Công cụ **không gọi nhầm ca còn lỗi nào là an toàn (0/57)** và gỡ đúng **18/29** ca đã vá. Mã hiện tại cho cùng hai con số này; bảng mới nhất ở cuối Bước 3.

## Bước 1. Đọc từng ca trong 8 ca

Cách làm: tìm đúng đoạn mã mà bản vá CVE thêm vào, so JAR Red Hat với bản upstream cùng phiên bản và bản upstream đã vá đầu tiên. Sau đó đối chiếu với tuyên bố VEX của Red Hat.

| Bản build Red Hat | CVE | Kết quả | Lý do |
|---|---|---|---|
| camel-sql 3.20.1.redhat-00050 | CVE-2024-22369 | **Đã vá** | Có `deserializationFilter` và `setObjectInputFilter`, giống bản 3.21.4 |
| artemis-server 2.28.0.redhat-00016 | CVE-2025-27427 | Còn lỗi | `createQueue()` thiếu kiểm tra routing type. Red Hat ghi "fix deferred" |
| undertow-core 2.0.21.Final-redhat-00001 | CVE-2024-1459 | Còn lỗi | Lớp chỉ khác thứ tự thành viên, không có thay đổi mã |
| undertow-core 2.2.26.SP1-redhat-00001 | CVE-2024-1635 | Còn lỗi | Lớp cần vá giống hệt upstream. Phần thay đổi là bản vá của CVE-2023-5379 |
| undertow-core 2.0.28.SP1-redhat-00002 | CVE-2026-28368 | Còn lỗi | Chỉ thêm một tùy chọn AJP không liên quan. Red Hat ghi "will not fix" |
| activemq-client 5.11.0.redhat-630262 | CVE-2018-11775 | Còn lỗi | Không có `verifyHostName`. Red Hat ghi "known affected" |
| activemq-client 5.11.0.redhat-630310 | CVE-2018-11775 | Còn lỗi | Như trên |
| wildfly-elytron-http-oidc 2.2.4.SP01-redhat-00001 | CVE-2024-12369 | Còn lỗi | Không có kiểm tra nonce. Red Hat vá ở 2.2.9 |

Vì luật gán nhãn cũ sai 7/8 ca, 28 ca "chắc chắn vá ngược" cũng được kiểm tra lại theo cách này. **Cả 28 ca đều đúng.** Riêng `hibernate-validator` dùng cách vá riêng của Red Hat.

## Bước 2. Vì sao loại 142 ca

| Lý do | Số ca |
|---|---:|
| Không có bản upstream cùng phiên bản để so (chủ yếu Keycloak) | 49 |
| Thông báo lỗ hổng không có liên kết tới bản vá trên GitHub | 49 |
| Không tìm thấy lớp mà bản vá sửa trong JAR | 20 |
| Không tải được JAR (14/15 không có JAR để kiểm tra, phần lớn là gói POM cha) | 15 |
| Bản build lại khác upstream quá nhiều | 9 |

**Nhóm còn lại có bị lệch không? Có.** Keycloak chiếm 47/142 ca bị loại nhưng chỉ 1/58 ca giữ lại.

Để ước lượng cho cả mẫu, dùng ngày biên dịch trong JAR: bản build có trước khi bản vá được biết đến thì gần như không thể chứa bản vá.

| Nhóm, trong 186 ca có JAR | Số ca |
|---|---:|
| Biên dịch trước khi bản vá được biết đến | 161 (146 ca sớm hơn trên 180 ngày) |
| Đã vá, xác nhận bằng mã | 4 |
| Đã vá, theo phiên bản Red Hat công bố | 4 |
| Còn lỗi | 6 |
| Chưa xác định được | 11 |

| Ước lượng cảnh báo sai | Tỷ lệ | Khoảng tin cậy 95% |
|---|---:|---|
| Chỉ tính ca xác nhận bằng mã | 4/186 = 2,2% | 0,8–5,4% |
| Thêm tuyên bố của Red Hat | 8/186 = 4,3% | 2,2–8,3% |
| Tối đa, nếu mọi ca chưa rõ đều sai | 19/186 = 10,2% | 6,6–15,4% |

## Bước 3. Chấm công cụ trên nhãn đã chốt

Ba scanner báo động cả 86 ca dưới đây.

| Đáp án | Số ca | Công cụ nói "còn lỗi" | "Đã vá" | "Cần xem lại" |
|---|---:|---:|---:|---:|
| Còn lỗi | 57 | 43 | **0** | 14 |
| Đã vá | 29 | 4 | **18** | 7 |

- **An toàn:** 0/57 cảnh báo thật bị gỡ nhầm (cận trên 95%: 6,3%).
- **Hữu ích:** gỡ đúng 18/29 cảnh báo sai, tức 62% (44–77%).
- 4 ca đã vá nhưng công cụ vẫn báo lỗi: cảnh báo được giữ nguyên, nên không nguy hiểm. Hai ca Undertow sai vì pull request vá gộp cả những thay đổi không liên quan.
- Trong 7 ca "cần xem lại", `httpcore5` và `jakarta.el` chỉ đổi hằng số, loại bản vá mà công cụ chưa nhận ra.

**Chạy lại ngày 23/12/2026** với bản đã sửa thêm D6–D9 ([kết quả từng ca](../pilot/results/redhat_tool_trial_after_d9.csv)): các con số trong bảng **không đổi**, nhưng có hai ca đổi chỗ cho nhau.

- `httpclient5 5.5.2.redhat-00002` / CVE-2026-64607: từ "đã vá" sang "cần xem lại", do quy tắc dự phòng nay chặt hơn (D9).
- `undertow-core 2.2.13.SP2-redhat-00001` / CVE-2021-3859: từ "cần xem lại" sang "đã vá", do đã tìm được bản `2.2.15.Final` trên Maven (D7).

**Chạy lại lần nữa, cùng ngày 23/12/2026,** sau khi cải thiện khâu tìm bản vá (D10–D16, [kết quả từng ca](../pilot/results/redhat_tool_trial_patch_finding.csv)):

| Đáp án | Số ca | Công cụ nói "còn lỗi" | "Đã vá" | "Cần xem lại" |
|---|---:|---:|---:|---:|
| Còn lỗi | 57 | 47 | **0** | 10 |
| Đã vá | 29 | 4 | **21** | 4 |

- Nhận thêm 3 bản đã vá: Undertow / CVE-2022-4492, Netty / CVE-2025-55163 và `jakarta.el` / CVE-2021-28170. Vẫn không gỡ nhầm ca còn lỗi nào.
- Đổi lại, hai bản ActiveMQ 5.11 / CVE-2026-49434 (ngoài 86 ca này) từ "còn lỗi" sang "cần xem lại", vì bằng chứng gần đúng của chúng mâu thuẫn nhau (D16).

**Chạy lại lần thứ ba, cùng ngày 23/12/2026,** sau khi sửa các lỗi do đợt [kiểm định pipeline](PIPELINE_CORRECTNESS_AUDIT.md) tìm ra ([kết quả từng ca](../pilot/results/redhat_tool_trial_after_audit.csv)). **Đây là số của mã hiện tại, dùng bảng này khi trích dẫn:**

| Đáp án | Số ca | Công cụ nói "còn lỗi" | "Đã vá" | "Cần xem lại" |
|---|---:|---:|---:|---:|
| Còn lỗi | 57 | 49 | **0** | 8 |
| Đã vá | 29 | 2 | **18** | 9 |

- Tính riêng 28 bản vá ngược đã xác minh: 17 nhận đúng, 2 báo còn lỗi, 9 cần xem lại (trước đó 20/4/4).
- Ba bản đã vá không còn được nhận ra: `undertow-core 2.2.23.SP2` (CVE-2022-4492, CVE-2023-1108) và `vertx-grpc-server 4.5.7` (CVE-2024-8391). Hai bản Undertow chỉ có một phần của các commit mà bản tin nêu, nên công cụ để người dùng xem lại.
- Hai báo nhầm giảm thành "cần xem lại": `jackson-databind 2.12.7` / CVE-2022-42003 và `undertow-core 2.3.20.SP4` / CVE-2025-12543, cũng vì mới có một phần commit.
- Xác nhận thêm 2 ca còn lỗi. Vẫn không gỡ nhầm ca còn lỗi nào.

**Kiểm tra thêm trên ca mới:** 7 ca Keycloak đã vá tìm được ở Bước 2 chưa từng dùng khi phát triển. Công cụ xác nhận đúng 4 ca, để 3 ca "cần xem lại", không sai ca nào. Bản đã sửa D1–D9 cho cùng kết quả; phần này chưa chạy lại với mã mới hơn.

## Giới hạn

- **Đây chưa phải phép thử cuối.** 86 ca này đã được dùng để tìm và sửa lỗi của công cụ.
- Việc đọc mã do trợ lý AI thực hiện. Sinh viên cần tự mở lại ít nhất 8 ca ở Bước 1 trước khi viết "kiểm tra thủ công" trong đồ án.
- 9/18 ca gỡ đúng là cùng một thư viện (Undertow); với mã hiện tại cũng là 9/18.
- Ngày công khai có thể muộn hơn ngày Red Hat vá nội bộ. Trong 53 ca giữ lại được biên dịch trước, không ca nào chứa bản vá, nên quy tắc này có vẻ đáng tin.

## Chạy lại

```bash
.venv/bin/python pilot/redhat_label_review.py
```

```bash
.venv/bin/python pilot/redhat_settled_report.py
```

Dữ liệu: [nhãn đã chốt](../pilot/results/redhat_settled_labels.csv) · [đo lại toàn bộ cặp](../pilot/results/redhat_relabel.csv) · [ca Keycloak mới](../pilot/results/redhat_tool_extra_keycloak.csv)
