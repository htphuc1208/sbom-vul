# Kiểm tra khôi phục SBOM trên JAR phát hành

Thí nghiệm kiểm tra hai kết quả từ cùng một đầu vào JAR. Kết quả thứ nhất là quan hệ giữa gói được phân phối và thư viện gốc có mã bên trong. Kết quả thứ hai là quyết định về advisory của phần mã đó. Các trạng thái nhãn phản ánh phạm vi JAR và tài liệu phát hành. Phép chấm chỉ xét mã có trong artifact.

## Thiết kế

Tập mẫu có chủ đích gồm 30 JAR phát hành. Có 20 JAR nhúng upstream, 8 JAR đối chứng cùng dự án và 2 JAR lấy từ các gói Debian trước và sau backport. Có năm cặp thành phần–CVE ở bốn họ upstream. Jackson Core và Jackson Databind được tính chung một họ khi ra quyết định. Các release lân cận trong cùng một dòng giúp so sánh trong từng dự án.

| Cohort | Kiểm chứng phạm vi và trạng thái |
|---|---|
| gRPC và Netty trong Flink | Bản catalog Gradle của gRPC ghi phiên bản Netty và tác vụ Shadow quy định relocation. POM của Flink xác nhận bản Netty và quy tắc đóng gói. [gRPC Shadow](https://github.com/grpc/grpc-java/blob/v1.75.0/netty/shaded/build.gradle) · [Giải thích của maintainer gRPC](https://github.com/grpc/grpc-java/issues/12416) · [POM Flink Netty](https://repo.maven.apache.org/maven2/org/apache/flink/flink-shaded-netty/4.2.6.Final-21.0/flink-shaded-netty-4.2.6.Final-21.0.pom) |
| Tika và Commons Compress | POM của ứng dụng cấu hình Shade. POM cha ghi phiên bản Commons Compress. Bản Tika Core là đối chứng cùng dòng phát hành. [Tika App](https://repo.maven.apache.org/maven2/org/apache/tika/tika-app/2.9.2/tika-app-2.9.2.pom) · [Tika Parent](https://repo.maven.apache.org/maven2/org/apache/tika/tika-parent/2.9.2/tika-parent-2.9.2.pom) · [Advisory Apache Commons](https://commons.apache.org/proper/commons-compress/security.html) |
| Flink và Jackson Core | POM cha ghim Jackson BOM và cấu hình Shade dùng chung. Hai dòng Flink Jackson và Flink JSON Schema cùng nhúng Jackson Core. Flink Core cung cấp đối chứng. [Flink Jackson Parent](https://repo.maven.apache.org/maven2/org/apache/flink/flink-shaded-jackson-parent/2.15.3-18.0/flink-shaded-jackson-parent-2.15.3-18.0.pom) · [Advisory FasterXML](https://github.com/FasterXML/jackson-core/security/advisories/GHSA-h46c-h94j-95f3) |
| Hadoop và Protobuf | POM của Hadoop Thirdparty ghim phiên bản protobuf-java và cấu hình Shade. Hadoop Common là đối chứng phạm vi JAR. [POM Hadoop Thirdparty 1.3.0](https://github.com/apache/hadoop-thirdparty/blob/rel/release-1.3.0/pom.xml) · [POM 1.4.0](https://github.com/apache/hadoop-thirdparty/blob/rel/release-1.4.0/pom.xml) · [Advisory Protobuf](https://github.com/advisories/GHSA-735f-pc8j-v9w8) |
| Debian và Jackson Databind | Snapshot cung cấp gói trước cập nhật. Debian DSA, changelog và security tracker xác nhận bản backport. Hai JAR giữ cùng phiên bản upstream 2.12.1. [Debian DSA](https://lists.debian.org/debian-security-announce/2022/msg00254.html) · [Changelog Debian](https://sources.debian.org/data/main/j/jackson-databind/2.12.1-1%2Bdeb11u1/debian/changelog) |

Danh sách ca, link chính xác của từng release, danh sách method lấy từ commit vá và tiêu chí tiếp tục nằm trong manifest. Bước khóa kiểm tra phạm vi bằng đường dẫn class trong archive, khớp SHA-256 của từng JAR và kiểm tra giao giữa mẫu thử với kho tham chiếu. Với bản Maven, nhãn bảo mật dựa trên phiên bản upstream ghi trong build và advisory của maintainer. Với Debian, nhãn cố định theo DSA và changelog của nhà phân phối. Một người đối chiếu nguồn cho đợt thử này. [Manifest](../pilot/heldout_cases.json) · [Dữ liệu khóa](../pilot/results/heldout_lock.json)

Kiểm tra phạm vi trước khi chạy xác định hai JAR JSON Schema có nhúng Jackson qua POM cha. Ở 17.0, cả 160 class Jackson Core trong hai gói có cùng đường dẫn và SHA-256. Ở 18.0, cả 195 class cũng trùng. Hai mẫu được sửa nhãn trước khi khóa dữ liệu, và hai JAR Flink Core được thêm làm đối chứng.

Mỗi JAR đầu vào được đặt tên `qNN.jar`. Bộ dự đoán chấm mọi CVE trong danh mục đã ghim. Mỗi JAR có một cặp JAR–CVE được thẩm định để tính điểm. Kho chính chứa phiên bản upstream, 80 artifact nền lấy theo thứ tự SHA-256 của tọa độ trong S3 và các wrapper phát hành lân cận. Hai lần đo độ nhạy lần lượt bỏ wrapper và bỏ các phiên bản upstream đúng của những mẫu thử. Class fingerprint ở cả hai phía dùng `HashDump` của pilot và Unshade `b39cc3a`. Bài đo dùng hash byte đã bỏ package theo cách của Unshade.

| Phương pháp | Quy tắc |
|---|---|
| Metadata | Đọc `pom.properties` trong JAR. Dùng manifest để gỡ nhập nhằng danh tính gói nếu có thông tin phù hợp. Tra snapshot OSV. |
| Metadata + class | Thêm `origin5` của pilot trên kho chung. Các vòng greedy bỏ fingerprint đã giải thích. Metadata được ưu tiên khi chọn version cho cùng tọa độ Maven. |
| Quan hệ nguồn gốc + tọa độ | Giữ các ứng viên tốt nhất cho mỗi GA theo ngưỡng pilot cố định là ít nhất ba class và ít nhất 10% class của tham chiếu. Giữ tín hiệu class dùng chung giữa các GA. |
| Quan hệ nguồn gốc + bằng chứng class | Dùng phiếu dạng class trước và sau vá của Experiment 3 trên các thành phần đã truy xuất. |
| Quan hệ nguồn gốc + bằng chứng method | Dùng luật Experiment 3 ở mức method, lùi về phiếu class khi thiếu bằng chứng. Yêu cầu phiếu dương hoặc âm trực tiếp để kết luận. |

Điểm quan hệ đếm cả hai đầu đúng, gồm GAV của gói phân phối và GA của upstream. Báo riêng khả năng tìm đúng upstream khi chưa rõ GAV của gói ngoài. Các chỉ số đó chỉ áp dụng cho 28 JAR Maven. Điểm advisory trên cả 30 JAR phân biệt cảnh báo sai, kết luận âm sai và chuyển rà soát. Tại cùng độ bao phủ, dùng số quyết định nhỏ hơn của hai phương pháp và báo kỳ vọng nếu hòa điểm ngay ngưỡng. Báo thêm so sánh ghép trên đúng các JAR mà cả hai cùng kết luận.

Tiêu chí quyết định được chốt trước khi chạy. Tiếp tục phát triển matcher nếu thu hồi thêm quan hệ đúng trên ít nhất hai họ upstream và giảm lỗi advisory ở cùng độ bao phủ trên ít nhất hai họ. Số kết luận âm sai ở cùng độ bao phủ cần giữ nguyên hoặc giảm.

## Kết quả

Trong 30 nhãn có 11 ca chứa phiên bản bị ảnh hưởng, 11 ca chứa phiên bản đã vá và 8 ca đối chứng vắng upstream. Kho chính có 153 tham chiếu, gồm 63 release upstream, 80 artifact nền và 10 wrapper lân cận. Kiểm tra SHA-256 xác nhận toàn bộ JAR truy vấn nằm ngoài kho tham chiếu. Cả 183 JAR tạo được fingerprint. [Bảng từng dự đoán](../pilot/results/heldout.csv) · [Số liệu tổng hợp](../pilot/results/heldout_summary.json)

| Cách làm | Tìm được upstream / 20 | Đúng cả gói phân phối và upstream / 20 | Quyết định / 30 | Cảnh báo đúng / 11 | Cảnh báo sai | Âm sai | Chuyển rà soát |
|---|---:|---:|---:|---:|---:|---:|---:|
| Metadata | 5 | 0 | 7 | 4 | 1 | 0 | 23 |
| Metadata + class | 12 | 3 | 18 | 9 | 1 | 0 | 12 |
| Quan hệ nguồn gốc + tọa độ | 20 | 3 | 22 | 11 | 1 | 0 | 8 |
| Quan hệ nguồn gốc + bằng chứng class | 20 | 3 | 21 | 10 | 0 | 0 | 9 |
| Quan hệ nguồn gốc + bằng chứng method | 20 | 3 | 22 | 11 | 0 | 0 | 8 |

Trên đúng 18 ca mà cả baseline lẫn phương pháp method đều quyết định, baseline sai 1 ca và phương pháp method sai 0 ca. Cả hai cảnh báo đúng 9 ca và có 0 kết luận âm sai trên giao đó. Phép so ở cùng độ bao phủ 18/30, với kỳ vọng khi hòa ngưỡng, cho cùng số cảnh báo đúng và sai. Bốn ca phương pháp method quyết định thêm gồm hai bản bị ảnh hưởng và hai bản đã vá. Cả tám đối chứng được chuyển rà soát vì hệ thống thiếu bằng chứng để kết luận cho cặp JAR–CVE đã gán nhãn.

### Wrapper tham chiếu có thể che upstream

Giữ bằng chứng theo từng GA thu hồi thêm tám upstream, gồm năm bản nhúng Netty và ba bản nhúng Jackson Core. Khi bỏ mười wrapper lân cận, baseline cũng tìm đủ 20/20 và có 22 quyết định. Hiệu ứng được quan sát trên hai họ và phụ thuộc vào thành phần kho. Phép đo xác định tác động của việc một ứng viên wrapper dùng hết fingerprint khớp trong vòng greedy.

GAV của gói phân phối được chốt đúng ở 7/28 JAR Maven bằng cả hai cách. Trong 21 ca chưa chốt, 16 JAR thiếu `pom.properties` của gói phân phối và 5 JAR có metadata của nhiều thành phần. Kiểm tra hậu nghiệm dùng tên dự án trong POM nhúng so với `Implementation-Title` nhận đúng thêm năm ca, gồm bốn Tika App và một Hadoop Thirdparty. Cả hai cách đã tìm được upstream ở năm ca này. Quy tắc bổ sung cho thấy có dư địa cải thiện phần đọc danh tính với chi phí thấp. Điểm chính và tiêu chí quyết định vẫn dùng phiên bản đã khóa.

### Backport Debian phân biệt được bằng mã

Hai gói Debian mang cùng tọa độ Maven `com.fasterxml.jackson.core:jackson-databind:2.12.1` trong JAR. DSA-5283-1 xác nhận `2.12.1-1+deb11u1` đã vá CVE-2022-42003. Đối chiếu tọa độ Maven phát cảnh báo trên cả hai JAR. Bằng chứng class nhận bản đã vá là âm và chuyển bản trước vá sang rà soát. Bằng chứng method phân biệt được cả hai theo nhãn Debian. Đây là cảnh báo sai duy nhất trong tập đã gán nhãn ở độ bao phủ chung. [Thông báo Debian](https://lists.debian.org/debian-security-announce/2022/msg00254.html)

### Giữ được trạng thái bản vá khi thiếu release tham chiếu

Lượt kiểm tra bỏ 16 tọa độ upstream đã định trước khỏi kho phiên bản và kho dạng mã. Phương pháp method vẫn ra đúng 22 quyết định gồm 11 cảnh báo đúng và 11 ca đã vá. Tập ứng viên của nó chứa phiên bản thật ở 5/20 bản nhúng và chốt đúng duy nhất ở 0/20. Năm trường hợp còn chứa phiên bản thật dùng metadata trong JAR. Phép kiểm tra dùng cùng truy vấn và đo ảnh hưởng của thiếu phiên bản trong kho.

## Quyết định

**Dừng hướng phát triển matcher tổng quát theo tiêu chí đã chốt.** Số quan hệ có đủ GAV của gói phân phối và upstream giữ nguyên ở 3/20. Số lỗi advisory giảm ở một họ với một bản Debian đã backport. Việc giữ quan hệ nguồn gốc và kiểm tra bản vá trên artifact vẫn tạo ra hai kết quả thực nghiệm riêng có thể theo đuổi. Kết quả thứ nhất là đo tác động của thành phần kho tham chiếu lên khả năng nhìn thấy upstream. Kết quả thứ hai là đo mức bất đồng giữa metadata phiên bản và trạng thái bản vá ở các dòng phát hành của nhà phân phối.

Phạm vi suy luận là các nhóm đã chọn, hash byte và 30 cặp JAR–CVE được thẩm định. Các phiên bản cùng dòng chia sẻ mã và cấu hình build. Kho gồm các release upstream lân cận được chọn có chủ đích. Các nhãn Maven dựa trên cấu hình phát hành, kiểm tra namespace và advisory upstream. Nhãn Debian lấy từ thông báo nhà phân phối. Điểm chỉ phản ánh phân tích tĩnh của artifact.

## Chạy lại

Chạy từ gốc kho. Cần Python 3.12, JDK 17, `dpkg-deb` và JAR CLI từ bản build Unshade `b39cc3a` dùng cho pilot. Lượt chạy này lấy CLI từ image pilot có ID `sha256:f937f4561ff9dfd10731f437e80d3253c8fd547f831930627ccb6d19eab72165`. Đường dẫn CLI mặc định là `pilot/work/heldout/unshade-cli.jar`. Có thể chỉ định JDK và CLI bằng `--java` và `--unshade-cli`.

```bash
python3 -I -B pilot/heldout.py fetch
python3 -I -B pilot/heldout.py hash
python3 -I -B pilot/heldout.py evaluate
```

Dữ liệu khóa lưu digest của nguồn và JAR, cùng danh sách phiên bản Maven bị ảnh hưởng theo snapshot OSV. Lượt chấm dùng snapshot đó. Dữ liệu tải và TSV lưu dưới `pilot/work/heldout/`. CSV chứa 2.250 dự đoán. Trường `labeled` chỉ ra các cặp có nhãn để tính điểm.
