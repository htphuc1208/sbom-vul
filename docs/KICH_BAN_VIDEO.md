# Kịch bản video gửi cô hướng dẫn

Thứ tự video: hình giới thiệu, chạy công cụ trực tiếp, rồi kết quả và câu hỏi trong [báo cáo tiến độ](https://claude.ai/artifact/JxvxzC1NtgLWJPX95BAo6r). Phần nói khoảng 5 đến 6 phút, chưa tính thời gian chờ công cụ chạy.

Mọi thứ cần để quay nằm trong thư mục [pilot/work/demo_video](../pilot/work/demo_video).

## 1. Chuẩn bị

Đọc lại báo cáo trước. Sửa những chỗ không giống cách bạn nói, nhất là 3 câu hỏi ở phần 5.

Đóng các chương trình nặng và chờ các đánh giá đang chạy nền xong rồi mới quay. Khi máy bận, mỗi tệp demo mất từ 1 đến 3 phút.

Nếu Studio đang mở thì tắt đi, rồi mở lại bằng lệnh này:

```bash
./pilot/work/demo_video/mo_studio.sh
```

Lệnh này mở Studio với lịch sử trống, nên cô chỉ thấy những gì bạn chạy trong video. Lịch sử thật của bạn không bị ảnh hưởng. Muốn quay lại từ đầu thì bấm `Ctrl+C` rồi chạy lại lệnh.

Mở sẵn 4 tab trình duyệt. Chuyển tab bằng `Alt+1` đến `Alt+4` (nếu không được thì `Ctrl+1` đến `Ctrl+4`).

| Tab | Nội dung |
|---|---|
| 1 | [gioi_thieu_1.png](../pilot/work/demo_video/gioi_thieu_1.png) |
| 2 | [gioi_thieu_2.png](../pilot/work/demo_video/gioi_thieu_2.png) |
| 3 | `http://127.0.0.1:8765`, trang Kiểm tra JAR, phóng to 125% |
| 4 | Báo cáo, phóng to 125% |

Hai hình giới thiệu xem đẹp nhất ở chế độ toàn màn hình (`F11`).

## 2. Cài OBS (chỉ làm một lần)

1. Mở OBS. Nếu có cửa sổ hướng dẫn, chọn "Optimize just for recording".
2. Ở khung Sources bấm dấu +, chọn "Screen Capture (XSHM)", bấm OK.
3. Settings, Video: cả hai độ phân giải `1920x1080`, 30 FPS.
4. Settings, Output: Recording Format là `mkv`.
5. Ở Audio Mixer, bấm dấu ba chấm cạnh Mic/Aux, chọn Filters, thêm "Noise Suppression".
6. Quay thử 10 giây rồi nghe lại. Kiểm tra xem con trỏ chuột có hiện trong video không, vì cô cần thấy bạn bấm nút.

## 3. Các cảnh

Quay mỗi cảnh thành một tệp riêng: `canh1.mkv`, `canh2.mkv`, `canh3.mkv`, `canh4a.mkv`, `canh4b.mkv`, `canh5.mkv`, `canh6.mkv`. Để chung một thư mục. Nói sai cảnh nào thì quay lại cảnh đó. Không cần nói đúng từng chữ.

### Cảnh 1: Giới thiệu bài toán (tab 1, khoảng 1 phút)

> Em chào cô ạ, em là Phúc. Trong video này em giới thiệu ngắn về đề tài, chạy công cụ cho cô xem, rồi xin cô góp ý ba điều ở cuối.
>
> Các công cụ quét lỗ hổng cho Java chủ yếu đọc tên và số phiên bản thư viện ghi trong file JAR. Nếu thông tin đó thiếu hoặc không khớp với mã bên trong thì kết quả sẽ sai.

Chỉ chuột vào hình bên trái.

> Trường hợp đầu là bỏ sót. File flink-shaded-netty có chứa Netty, nhưng Netty đã bị đổi tên package và không có khai báo Maven, nên công cụ quét báo 0 lỗ hổng. Lý do là công cụ phải nhận ra trong file có thư viện nào rồi mới tra lỗ hổng được. Em thử riêng bước nhận ra thư viện này với Trivy, OSV-Scanner và Syft, là công cụ liệt kê thư viện mà Grype dùng. Có 162 lượt thư viện bị nhúng mà không có khai báo Maven, cả ba không nhận ra đúng lượt nào.

Chỉ chuột vào hình bên phải.

> Trường hợp thứ hai là báo nhầm. Nhà cung cấp có thể vá lỗi trên bản cũ mà vẫn giữ số phiên bản gốc. Em kiểm tra 28 bản của Red Hat đã vá kiểu này, Trivy, Grype và OSV-Scanner báo nhầm cả 28.

### Cảnh 2: Cách làm (tab 2, khoảng 40 giây)

> Công cụ của em đọc bytecode trong file JAR. Nó tìm xem bên trong có thư viện nào, tra lỗ hổng của các thư viện đó, rồi với mỗi lỗ hổng thì so từng hàm với bản còn lỗi và bản đã vá. Cuối cùng nó chạy lại các công cụ quét với kết quả mới.
>
> Mỗi lỗ hổng có một trong ba kết quả: còn lỗi, đã vá, hoặc cần xem lại. Khi không đủ bằng chứng thì em để là cần xem lại, vì báo nhầm là an toàn thì người dùng sẽ bỏ qua một lỗ hổng có thật.
>
> Bây giờ em chạy thử công cụ cho cô xem ạ.

### Cảnh 3: Chạy trực tiếp với thư viện bị giấu (tab 3)

1. Bấm vào ô "Kéo tệp JAR hoặc WAR vào đây", chọn `flink-shaded-netty.jar`. Dừng một chút để cô đọc được tên tệp.
2. Bấm nút **Kiểm tra**.

> Em chọn file flink-shaded-netty rồi bấm Kiểm tra.

Màn hình hiện 4 bước và số giây đã chạy. Nói trong lúc chờ:

> Công cụ đang chạy ạ. Bước đầu là đọc JAR và nhận diện thư viện, sau đó là tra lỗ hổng, so mã với bản vá, rồi chạy ba công cụ quét. Tất cả đều chạy trên máy của em.

Nói xong mà chưa có kết quả thì cứ im lặng chờ, không dừng quay. Đoạn chờ sẽ tua nhanh sau. Khi có kết quả:

3. Chỉ vào câu tóm tắt "68 cảnh báo: 17 cần sửa và 51 cần xem lại".
4. Cuộn xuống cuối trang, mở "Số cảnh báo từ từng scanner". Chỉ cột 0 và cột 66.
5. Cuộn lên, gõ `55163` vào ô tìm, bấm vào dòng CVE. Chỉ dòng "1 hàm khớp bản còn lỗi".

> Công cụ tìm ra 23 thư viện bị giấu trong file này. Nếu chỉ đọc khai báo thì cả ba công cụ quét đều báo 0. Sau khi thêm các thư viện vừa tìm được thì chúng báo 66 cảnh báo.
>
> Công cụ của em tra thêm được 2 cảnh báo, tổng cộng là 68. Trong đó có 17 cảnh báo được xác nhận là còn lỗi. Ví dụ CVE này, hàm trong file trùng với bản còn lỗi. 51 cảnh báo còn lại chưa đủ bằng chứng nên để cần xem lại.

### Cảnh 4: Chạy trực tiếp với hai file cùng phiên bản (tab 3)

Phần a, file chưa vá:

1. Bấm "Kiểm tra JAR" ở menu trái, chọn `jackson-databind-chua-va.jar`, bấm **Kiểm tra**.

> Tiếp theo là hai file jackson-databind lấy từ gói Debian. Cả hai đều ghi phiên bản 2.12.1, nhưng một file chưa vá và một file đã vá. Em chạy file chưa vá trước.

2. Khi có kết quả, gõ `42003` vào ô tìm, bấm vào dòng CVE. Chỉ dòng "10 hàm khớp bản còn lỗi".

> Với CVE-2022-42003, cả 10 hàm đều khớp bản còn lỗi, nên cảnh báo này là đúng.

Phần b, file đã vá:

3. Bấm "Kiểm tra JAR", chọn `jackson-databind-da-va.jar`, bấm **Kiểm tra**.

> Bây giờ em chạy file đã vá.

4. Khi có kết quả, gõ `42003`, bấm vào dòng CVE. Chỉ "2.12.1" và "10 hàm khớp bản đã vá". Không bấm "Xác nhận bỏ qua".

> Số phiên bản vẫn là 2.12.1, và cả ba công cụ quét vẫn báo lỗi này. Nhưng khi so mã thì cả 10 hàm đều khớp bản đã vá, nên công cụ của em đề nghị bỏ qua cảnh báo. Người dùng sẽ là người xác nhận.

### Cảnh 5: Kết quả (tab 4, phần 3 của báo cáo, khoảng 1 phút)

> Để đánh giá, em để riêng 102 CVE chưa dùng lúc làm công cụ, giữ nguyên mã nguồn rồi chạy một lần. Công cụ trả lời được 55 CVE.
>
> Lỗi nặng nhất là bản còn lỗi mà báo an toàn. Trong 38 bản thì có 1 bản bị sai như vậy, là một bản Spring. Em đã tìm ra nguyên nhân và sửa, nhưng chưa thử lại trên dữ liệu mới nên chưa dám nói là hết lỗi. Trong 52 bản không có lỗi thì có 1 bản bị báo nhầm.
>
> Em cũng so với Jaralyzer trên 22 CVE mà hai bên cùng hỗ trợ. Trong 75 bản, Jaralyzer trả lời 62 bản và đúng 57. Công cụ của em chỉ trả lời 22 bản, đúng cả 22. Tính theo CVE thì Jaralyzer hơn ở 10 CVE, còn lại là bằng nhau. Vậy là em chưa bằng Jaralyzer, chủ yếu vì họ có sẵn kho bản vá do người thu thập, còn em phải tự tìm.

### Cảnh 6: Chỗ vướng và câu hỏi (tab 4, phần 4 và 5, khoảng 1 phút 20 giây)

Dừng một chút sau mỗi câu hỏi.

> Em đang vướng nhất ở khâu tìm bản vá: 47 trong 102 CVE không có câu trả lời, trong đó 20 CVE là do không tìm thấy commit vá. Ngoài ra, khi kho mẫu không có đúng phiên bản thư viện thì công cụ chỉ tìm được khoảng 31 phần trăm số CVE cần tìm.
>
> Em xin cô góp ý ba điều ạ.
>
> Thứ nhất, em nên thu hẹp đề tài vào phần kiểm tra bản vá khi đã biết thư viện và CVE, hay vẫn giữ cả phần tìm thư viện ẩn? Phần tìm thư viện ẩn hiện chưa tốt hơn cách làm có sẵn, nên em nghiêng về thu hẹp.
>
> Thứ hai, điểm khác của em so với Jaralyzer là tự tìm bản vá và không kết luận khi thiếu bằng chứng. Như vậy đã đủ cho đồ án chưa, hay em cần làm thêm gì ạ?
>
> Thứ ba, có 23 trường hợp mà các nguồn ghi khác nhau về việc có lỗi hay không. Em cần hai người đọc lại độc lập, cô gợi ý giúp em nên nhờ ai được không ạ?
>
> Em cảm ơn cô đã xem ạ.

## 4. Tua nhanh đoạn chờ, ghép và gửi

Chép hai tệp `tua_nhanh.sh` và `ghep_video.sh` vào thư mục chứa các cảnh, rồi mở terminal ở đó.

Nếu cảnh 3 có đoạn chờ dài, ví dụ từ 0:40 đến 1:25, tua nhanh đoạn đó 8 lần. Video sẽ hiện chữ "Tua nhanh đoạn chờ" để cô biết là không cắt bỏ gì:

```bash
./tua_nhanh.sh canh3.mkv 0:40 1:25
```

Kết quả là tệp `canh3_tua.mkv`. Làm tương tự với `canh4a.mkv` và `canh4b.mkv`.

Ghép các cảnh theo đúng thứ tự (tệp nào không tua thì ghi tên gốc):

```bash
./ghep_video.sh canh1.mkv canh2.mkv canh3_tua.mkv canh4a_tua.mkv canh4b_tua.mkv canh5.mkv canh6.mkv
```

Xem lại `video_gui_co.mp4` một lượt, rồi gửi kèm báo cáo. Tin nhắn mẫu:

> Em chào cô ạ. Em gửi cô video chạy thử công cụ và báo cáo ngắn về đề tài của em. Em mong cô góp ý giúp em ba câu hỏi ở phần 5 của báo cáo. Nếu cô bận thì cô trả lời giúp em câu 1 trước ạ. Em cảm ơn cô.

## 5. Những câu dễ nói nhầm

| Không nói | Vì sao |
|---|---|
| "Hơn Jaralyzer" hoặc "an toàn hơn Jaralyzer" | Jaralyzer hơn ở 10 CVE. Số lần sai ít hơn chưa có ý nghĩa thống kê |
| "Đã sửa nên không còn báo an toàn sai" | Bản sửa chưa được thử trên dữ liệu mới |
| "Xác minh được cả 68 cảnh báo" | Chỉ 17 cảnh báo được xác nhận |
| "Tìm ra phiên bản Netty nhờ bytecode" | Bytecode cho biết có Netty. Số 4.1.100 lấy từ `META-INF/DEPENDENCIES` trong JAR |
| "Công cụ quét sai trên Debian" | Chỉ sai khi JAR bị lấy ra khỏi gói. Còn đủ thông tin gói thì Trivy và Grype đúng 34/34 cặp |

Nếu cô hỏi về Red Hat: mã hiện tại nhận đúng 17/28 bản đã vá, báo nhầm 2 và để 9 bản cần xem lại. Trong 57 trường hợp còn lỗi, không trường hợp nào bị báo an toàn. Em đã dùng dữ liệu này để chỉnh công cụ nên đây không phải kết quả kiểm thử.

Nguồn số liệu: [kiểm chứng scanner](kiem_chung_scanner_2026-12-20.md) (162 và 28), [kiểm thử chính](../pilot/results/exploit_eval_test_main.json) (55/102, 38, 52), [so với Jaralyzer](JARALYZER_COMPARISON.md), [kiểm định pipeline](PIPELINE_CORRECTNESS_AUDIT.md) (31%), [Red Hat](KET_QUA_RED_HAT_3_BUOC.md) (17/28, 57).
