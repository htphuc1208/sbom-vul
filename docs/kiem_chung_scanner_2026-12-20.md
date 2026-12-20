# Kiểm chứng công cụ quét Java hiện có trên hiện vật phát hành

**Ngày đo 20/12/2026.** Câu hỏi: hai vấn đề mà đồ án nhắm tới có thực sự xảy ra với các công cụ đang được dùng rộng rãi hay không.

1. Scanner có bỏ sót thư viện nhúng (shaded/uber-JAR) không?
2. Scanner có tiếp tục báo CVE sau khi nhà phân phối đã backport bản vá không?

Mỗi kết quả gắn với một tệp (SHA-256), một công cụ, một cấu hình đầu vào và một snapshot cơ sở dữ liệu. Các công cụ dùng bản phát hành mới nhất tại ngày đo: Syft 1.58.0, Trivy 0.77.0, Grype 0.124.0 và OSV-Scanner 2.8.0.

## Kết luận

| Vấn đề | Có tồn tại không | Bằng chứng chính |
|---|---|---|
| Thư viện nhúng **không có metadata Maven** | **Có, và lặp lại ở cả ba công cụ** | 162 thành phần nhúng không có `pom.properties`, nằm trong 34/514 JAR. Syft, Trivy và OSV-Scanner **không nhận đúng tọa độ ở ca nào (0/162)**. Khi có metadata, cả ba đều nhận đúng (100/100). |
| Báo CVE sau backport, **khi quét hệ thống Debian/Ubuntu bình thường** | **Không** | Trên rootfs có đủ dữ liệu dpkg, Trivy và Grype báo đúng cả **34/34** cặp Debian: có cảnh báo trước vá, hết cảnh báo sau vá. Kết quả này được xác nhận lại trên container thật (4/4 cặp). |
| Báo CVE sau backport, **khi JAR bị tách khỏi gói** | **Có** | Khi quét JAR rời, mọi ca scanner báo được CVE trước vá vẫn bị báo sau vá: Trivy 24/24, OSV-Scanner 24/24, Grype 27/27. |
| Báo CVE sau backport, **hiện vật Maven do nhà cung cấp vá lại (Red Hat)** | **Có** | Có 28 bản build Red Hat mà chính Red Hat ghi là đã vá, và bytecode xác nhận lớp vá đã thay đổi so với upstream cùng phiên bản. Cả **28/28** bị Trivy, Grype và OSV-Scanner báo CVE. Quần thể có thể bị báo nhầm kiểu này là 41.032 cặp (bản build, CVE). |

**Đính chính kết quả sơ bộ.** Lượt đo trước ghi nhận "Trivy bật cả OS lẫn Java vẫn báo sau vá ở 27/34 cặp". Con số đó sai do cách dựng phép thử. Rootfs khi ấy chỉ có `/var/lib/dpkg/status`, thiếu `/var/lib/dpkg/info/<gói>.list`. Khi có tệp `.list` như mọi hệ thống cài bằng dpkg, Trivy biết các JAR trong `/usr/share/java` thuộc gói OS. Nó bỏ chúng khỏi phần quét ngôn ngữ và chỉ chấm theo dữ liệu bảo mật của distro, nên số ca báo nhầm về 0/34. Grype cũng cho 0/34.

**Ý nghĩa cho đồ án.**
- Chức năng **phục hồi danh tính thư viện nhúng** nhắm đúng vào một lỗ hổng có thật và có tính quyết định. Cả ba công cụ đều chỉ dựa vào metadata, nên thiếu metadata là bỏ sót.
- Chức năng **kiểm tra lại cảnh báo sau backport** có giá trị khi JAR không còn ngữ cảnh gói. Trường hợp rõ nhất là hiện vật Maven do nhà cung cấp vá lại, như các bản `-redhat-NNNNN` mà ứng dụng kéo về qua Maven. Ở đây không có cơ sở dữ liệu distro nào để scanner tra, nên cả ba công cụ đều báo nhầm. Trường hợp khác là JAR sao chép từ gói distro sang image khác hoặc đóng vào thư mục `lib/` của ứng dụng. Không nên tuyên bố rằng scanner sai khi quét container Debian/Ubuntu thông thường, vì phép đo này cho thấy điều ngược lại.
- Kiểm tra lại cảnh báo không thể chỉ dựa vào số phiên bản. Trong mẫu ngẫu nhiên các bản Red Hat bị gắn cờ, đa số không có thay đổi ở lớp vá nên cảnh báo là đúng; chỉ một phần nhỏ là backport. Công cụ cần đọc chính bytecode để phân biệt hai trường hợp.

## 1. Thư viện nhúng

### 1.1 Phép đo rộng trên 514 JAR

Đầu vào gồm toàn bộ 514 JAR có trong thư mục tải của khảo sát census_s3, tương ứng 514 tọa độ groupId–artifactId. Tập này được chọn có chủ đích, ưu tiên bundle, shaded JAR và thư viện có lịch sử CVE. Vì vậy các tỷ lệ dưới đây mô tả tập đo này, không phải toàn bộ Maven Central.

Bộ tham chiếu gồm **2.363 thư viện upstream (5.226 phiên bản)**, lấy từ các JAR có sẵn trong repo. Một thư viện được tính là nhúng trong JAR ngoài khi:
- có ít nhất 10 đường dẫn lớp top-level xuất hiện trong JAR ngoài, có thể dưới một tiền tố relocation;
- các lớp đó phủ ít nhất 30% một phiên bản phát hành của thư viện.

Mã của chính dự án được loại ra (cùng groupId, hoặc chung ba thành phần đầu của groupId).

Tìm được **282 thành phần bên thứ ba trong 49 JAR**:

| Metadata của thành phần trong JAR | Số thành phần (số JAR) | Syft | Trivy | OSV-Scanner |
|---|---:|---:|---:|---:|
| Có `pom.properties` đúng tọa độ | 100 (18) | 100 | 100 | 100 |
| Có `pom.properties` dưới tọa độ khác (fork, POM chuyển hướng) | 20 (17) | báo theo tọa độ đó: 20 | 20 | 20 |
| **Không có metadata** | **162 (34)** | **0** | **0** | **0** |

Chi tiết nhóm không có metadata:
- 161/162 ca không có bất kỳ gói nào cùng artifactId hoặc cùng groupId trong đầu ra. Ca còn lại chỉ có một module anh em được báo.
- 124/162 ca đã bị relocate sang tiền tố khác, ví dụ `org/apache/flink/shaded/jackson2/...` hoặc `com/google/appengine/repackaged/...`.
- Các ca trải trên 114 thư viện và 26 groupId ngoài khác nhau. Năm JAR nhiều nhất chiếm 91/162 thành phần: Pulsar, Flink, AppEngine.
- **79/162 thành phần (trong 21 JAR) thuộc thư viện đã có ít nhất một advisory trong OSV**, ví dụ netty, jackson, guava, protobuf, snakeyaml, httpclient. Đây là các ca có nguy cơ mất cảnh báo CVE. Phép đo này chưa xác định phiên bản nhúng có thực sự nằm trong dải ảnh hưởng hay không.

Ba công cụ cho kết quả giống hệt nhau ở cả 282 ca, nhất quán với việc cả ba cùng đọc `META-INF/maven/*/pom.properties`.

**Độ chính xác của phép khớp.** Đã kiểm tra tay 25 ca bỏ sót chọn ngẫu nhiên. Cả 25 đều là thư viện nhúng thật, đúng họ thư viện, cho độ chính xác 25/25 (cận dưới khoảng tin cậy 95% Wilson ≈ 0,87). Một ca gán đúng họ nhưng sai biến thể: Guava bị gán là `guava-jdk5`. Trong lần chạy đầu, phép khớp gặp hai kiểu sai:
- bundle OSGi béo trong bộ tham chiếu hút mất các lớp của thư viện bên trong;
- lớp của chính JAR ngoài bị gán cho một thư viện khác trùng tên lớp.

Cả hai đã được sửa trước khi chạy lượt cuối. Bộ tham chiếu chỉ gồm thư viện có sẵn trong repo, nên số thành phần tìm được là **cận dưới**.

### 1.2 Phép đo hẹp, đối chiếu chéo

Phép đo hẹp dùng dấu lớp chặt cho năm họ thư viện: ASM, Guava, Jackson Databind, Netty Buffer và ZooKeeper. Một ca dương yêu cầu ba lớp đặc trưng có magic byte hợp lệ và ít nhất 10 lớp trùng với JAR upstream đối chứng. Kết quả cùng chiều: **40 cặp JAR–thư viện trong 26 JAR**. 16 cặp có `pom.properties` được cả ba công cụ nhận đúng tọa độ và phiên bản. 24 cặp không có metadata (trong 16 JAR) bị cả ba bỏ sót. Với năm JAR upstream đối chứng, cả ba công cụ đều nhận ra thư viện.

### 1.3 Hậu quả ở bước tra CVE: Netty trong Flink

JAR upstream `netty-codec-http2-4.1.100.Final` nằm trong dải ảnh hưởng của CVE-2025-55163. Trivy, Grype và OSV-Scanner đều báo CVE này. Cả ba bản `flink-shaded-netty-4.1.100.Final-18.0/-19.0/-20.0` giữ đủ 281/281 đường dẫn lớp của package HTTP/2 sau khi đổi tiền tố. Ba công cụ trả về **0 advisory** trên cả ba bản Flink. Syft chỉ thấy gói bọc, với tên `flink-shaded-netty:flink-shaded-netty@4.1.100.Final-xx` suy từ chính JAR; không có groupId thật và không có thành phần Netty nào. Phép đo tái hiện việc mất cảnh báo. Bộ dấu đường dẫn lớp không tự xác minh trạng thái bản vá trong bytecode.

## 2. Backport

### 2.1 Bộ ca

Có **34 cặp Debian**. Đơn vị đếm là bộ (gói, release, CVE, cặp phiên bản). Bộ ca bao phủ 20 source package và 30 CVE. Phiên bản sau vá của cả 34 cặp đều trùng `fixed_version` trong Debian Security Tracker. Trong đó **20 cặp có bằng chứng cấp lớp**: patch có mã CVE nằm trong quilt series của source package, và có lớp tương ứng với tệp Java trong patch thực sự thay đổi trong JAR.

Ngoài Debian có hai ca Ubuntu:
- Tomcat 9.0.58 trên Jammy: 9.0.58-1 → 9.0.58-1ubuntu0.2, vá CVE-2023-44487. Đây là backport riêng của Ubuntu.
- Logback 1.2.11 trên Noble: 1:1.2.11-5, vá CVE-2023-6378.

### 2.2 Kết quả theo quy trình quét

| Quy trình quét | Công cụ | Báo CVE trước vá (/34) | Vẫn báo sau vá (/34) | Sau vá, 20 cặp có bằng chứng lớp |
|---|---|---:|---:|---:|
| JAR rời | Trivy | 24 | **24** | 16/16 ca báo trước vá |
| JAR rời | OSV-Scanner | 24 | **24** | 16/16 |
| JAR rời | Grype | 27 | **27** | 19/19 |
| Rootfs có dữ liệu dpkg đầy đủ | Trivy (OS + Java, mặc định) | 34 | **0** | 0/20 |
| Rootfs có dữ liệu dpkg đầy đủ | Grype | 34 | **0** | 0/20 |
| Container thật, 4 cặp | Trivy (image) và Grype | 4/4 | **0/4** | — |
| *Rootfs thiếu `info/*.list` (lượt trước, không đại diện)* | *Trivy* | *34* | *27* | *16/20* |

Cách đọc bảng:
- **Quét JAR rời** không có thông tin gói. Mọi ca công cụ phát hiện được CVE trước vá đều vẫn bị báo sau vá. Ở 7–10 cặp còn lại, công cụ không báo cả hai phía nên không chấm được báo nhầm.
- **Rootfs có dữ liệu dpkg đầy đủ** được dựng bằng cách giải nén gói và ghi `dpkg/status`, `info/<gói>.list` và `info/<gói>.md5sums` đúng như dpkg tạo khi cài. Trivy không đếm JAR nào như gói ngôn ngữ. Với Grype, Syft gắn quan hệ `ownership-by-file-overlap` cho 505/505 JAR thuộc gói. Cả hai đều chấm theo dữ liệu bảo mật của Debian.
- **Container thật** được dựng bằng `dpkg -i` trên `debian:bookworm-slim` và `ubuntu:jammy` cho các ca async-http-client, commons-lang3, netty và Tomcat. Kết quả trùng với rootfs mô phỏng. Ở ca netty, Grype vẫn báo một số advisory ở cấp JAR. Tất cả đều là CVE mà Debian còn ghi là chưa vá cho gói này và cũng được báo qua gói `deb`. Không có CVE nào chỉ được báo ở cấp JAR, và CVE mục tiêu đã được backport thì không bị báo.

**Hai ca Ubuntu:**
- **Logback (Noble):** quét JAR rời thì cả ba công cụ báo CVE-2023-6378 trên cả JAR upstream lẫn JAR đã vá của Ubuntu. Trên rootfs có dữ liệu dpkg, Trivy và Grype không báo CVE này trên bản đã vá.
- **Tomcat (Jammy):** quét JAR rời không báo CVE-2023-44487 ở cả hai phía. Theo ngữ cảnh Ubuntu, Trivy và Grype báo trước vá và hết báo sau vá.

### 2.3 Chỗ vấn đề còn tồn tại

Báo nhầm sau backport chỉ xuất hiện khi JAR được quét không kèm dữ liệu gói của distro, chẳng hạn:
- multi-stage build sao chép `/usr/share/java/*.jar` sang image runtime;
- JAR distro được đóng vào ứng dụng;
- hiện vật Maven do nhà cung cấp vá lại mà vẫn giữ số phiên bản upstream, ví dụ các bản `-redhat-NNNNN`.

Trường hợp cuối là kênh backport ngoài distro quan trọng nhất cho ứng dụng Java, được đo ở mục 2.4.

### 2.4 Backport ngoài distro: hiện vật Maven của Red Hat

**Quần thể.** Đã tra `maven-metadata.xml` trên kho `maven.repository.redhat.com/ga` cho cả 3.342 thư viện có advisory trong DB OSV Maven. Phiên bản được so theo đúng quy tắc `ComparableVersion` của Maven (đã kiểm thử trên 16 ca, gồm các hậu tố `redhat`, `SP`, `Final`). Kết quả:
- 535 thư viện có bản build `redhat-*`, tổng 20.342 bản.
- Ở 437 thư viện, có bản build rơi vào dải ảnh hưởng của advisory. Tổng cộng **83.354 cặp (bản build, advisory)** trên 11.239 bản build, tương ứng **41.032 cặp (bản build, CVE)** và 1.320 CVE.

Đây là các cặp mà scanner dựa trên OSV/GHSA sẽ báo khi gặp JAR đó.

**Red Hat ghi gì.** Đã tải VEX CSAF của Red Hat cho 1.320 CVE (có 1.274 tệp). VEX hiếm khi ghi trạng thái ở mức purl Maven cho từng bản build: phần lớn chỉ ghi theo sản phẩm hoặc gói RPM. Chỉ khoảng 350 cặp có trạng thái ở cấp thành phần, trong đó:
- **78 cặp Red Hat ghi `fixed`**, thuộc 66 bản build và 45 thư viện. Đây là nhóm A.
- 37 cặp chỉ ghi `known_affected`, dùng làm đối chứng (nhóm B).

**Xác minh bằng bytecode.** Với mỗi cặp:
1. Tải JAR Red Hat và JAR upstream cùng phiên bản gốc từ Maven Central.
2. Lấy các lớp mà commit hoặc pull request vá (theo tham chiếu GitHub của advisory) chạm tới.
3. So `javap -c -p` sau khi bỏ chỉ số constant pool. 60 lớp không liên quan được dùng làm đối chứng nhiễu, vì Red Hat build lại từ mã nguồn bằng trình biên dịch riêng. Ca có trên 10% lớp đối chứng khác nhau bị loại là nhiễu.
4. Với các ca lớp vá khác upstream, so tiếp từng phương thức với bản upstream đã vá đầu tiên trên cùng nhánh.

| Nhóm | Lớp vá khác upstream | Trong đó có phương thức giống hệt bản upstream đã vá | Lớp vá không đổi | Không xác định |
|---|---:|---:|---:|---:|
| A. Red Hat ghi `fixed` (78) | **28** | **25** | 6 | 44 |
| B. Red Hat ghi `known_affected` (37) | 1 | 1 | **18** | 18 |

Ví dụ backport đã xác minh:
- `netty-codec-http2 4.1.121.Final-redhat-00003` với CVE-2025-55163: phương thức `Http2ConnectionHandler.onStreamError` giống hệt bản 4.1.124.Final.
- `jackson-databind 2.12.7.redhat-00003` với CVE-2022-42003 và CVE-2022-42004: 18 phương thức giống hệt bản 2.12.7.1.
- `jakarta.el 3.0.3.redhat-00006` với CVE-2021-28170.

28 ca thuộc 13 thư viện: httpclient5, httpcore5, httpcore5-h2, jackson-core, jackson-databind, netty-codec-http2, jakarta.el, hibernate-validator, undertow, quarkus-vertx-http, vertx-grpc-server, camel-google-pubsub, camel-infinispan.

Ở nhóm đối chứng B, 18/19 ca xác định được không có thay đổi, khớp với trạng thái Red Hat ghi. Ca còn lại là activemq-all 5.11: Red Hat có mang mã upstream vào các lớp vá, nhưng từ một nhánh cách xa (5.19.8). Nhiều khả năng đó là bản vá của một CVE khác trên cùng lớp.

**Kết quả quét JAR rời.**

| Tập | Số cặp có JAR | Trivy | Grype | OSV-Scanner | Cả ba |
|---|---:|---:|---:|---:|---:|
| A, backport đã xác minh bằng bytecode | 28 | **28** | **28** | **28** | **28** (Wilson 95%: 0,88–1,00) |
| A, toàn bộ cặp Red Hat ghi `fixed` | 76 | 72 | 72 | 72 | 69 |
| B, Red Hat ghi `known_affected` | 37 | 35 | 36 | 36 | 34 |
| Mẫu ngẫu nhiên 200 cặp từ quần thể | 186 | 169 | 184 | 172 | 167 |

Cả ba công cụ đều đọc được `pom.properties` và báo đúng phiên bản `…redhat-NNNNN`. Sau đó chúng so phiên bản đó với dải ảnh hưởng của upstream, nên coi bản build là còn lỗi.

**Backport phổ biến đến đâu.** Mẫu ngẫu nhiên 200 cặp được rút từ 41.032 cặp với seed cố định:
- 58 cặp xác định được bằng bytecode.
- **50 cặp không có thay đổi ở lớp vá**, nên cảnh báo của scanner là đúng.
- 8 cặp có thay đổi, tức 13,8% (Wilson 95%: 7,2–24,9%). Trong đó 6 cặp có phương thức giống hệt bản upstream đã vá.

8 cặp này chỉ là **cận trên**. Bản build Red Hat thường gom nhiều bản vá trên cùng lớp, và một số ca bị đánh dấu thay đổi cho CVE công bố sau khi JAR xuất hiện trên kho.

Kết luận cho mục này:
- Báo nhầm sau backport ở hiện vật Maven của nhà cung cấp **có thật và lặp lại ở cả ba công cụ**.
- Nhưng trong toàn bộ cảnh báo trên bản build Red Hat, phần lớn là cảnh báo đúng.
- Giá trị của một công cụ kiểm tra lại nằm ở khả năng tách đúng phần nhỏ đã backport, không phải ở việc gỡ hàng loạt cảnh báo theo tên nhà cung cấp.

## 3. Phương pháp và cách lặp lại

- **Cấu hình công cụ.**
  - Trivy chạy `rootfs` vì chế độ `fs` không liệt kê JAR đối chứng khi chạy thử.
  - OSV-Scanner dùng `scan source --offline --no-ignore --all-packages --x-plugins=java/archive`.
  - Syft và Grype dùng `dir:`.
  - Mọi lượt đều tắt cập nhật cơ sở dữ liệu. Trạng thái chạy, đối số, stderr và JSON gốc được lưu cho từng lượt. Cả 597 đầu vào có trạng thái `ok` ở cả bốn công cụ.
- **Snapshot dữ liệu.**
  - Trivy DB cập nhật 2026-12-20T13:09Z; Trivy Java DB cập nhật 2026-12-20T00:58Z.
  - Grype DB v6.1.11, bản 2026-12-20T00:17Z.
  - OSV Maven `all.zip` sửa đổi lần cuối 2026-12-18T23:48Z.
  - Phần Red Hat (đo 20–21/12/2026) dùng chung các snapshot trên. `maven-metadata.xml` và VEX CSAF lấy trực tiếp từ `maven.repository.redhat.com/ga` và `security.access.redhat.com/data/csaf/v2/vex/`. Bytecode được dịch ngược bằng `javap` của JDK 17.0.20.
  - Ảnh gốc `debian:bookworm-slim@sha256:8fc23199…` và `ubuntu:jammy@sha256:f8094bc5…`.

  Mã băm đầy đủ nằm trong [direct_audit_run.json](../pilot/results/direct_audit_run.json).
- **Đối chiếu backport.** SHA-256 của cả hai JAR được kiểm tra với mẫu đã lưu và đối chiếu với tệp thường trong gói đã giải nén. Mỗi JAR được quét dưới tên tệp thật trong gói. Một tệp trước đây bị gán tên `netty-handler` thực tế là `netty-handler-proxy.jar`.
- **Giới hạn.**
  - Tập 514 JAR thiên về shaded JAR.
  - Bộ tham chiếu chỉ gồm thư viện có sẵn, nên số thành phần nhúng là cận dưới.
  - Chưa suy ra phiên bản của thành phần bị bỏ sót, nên chưa đếm được số CVE thực sự bị mất ngoài ca Netty.
  - Các cặp backport được chọn theo CVE và có lặp lại thư viện, CVE và bản phát hành.
  - Ở phần Red Hat, nhóm A là các ca Red Hat chủ động ghi ở mức thành phần, nên không đại diện cho mọi backport. Nhiều ca không xác định được vì advisory thiếu commit vá, không có JAR upstream cùng phiên bản (ví dụ các bản `SP` chỉ có ở Red Hat), hoặc bị nhiễu do build lại. Tiêu chí "phương thức giống hệt bản upstream đã vá" có thể bỏ sót backport viết lại theo cách khác. Nó cũng có thể tính nhầm một bản vá khác trên cùng lớp, nhất là khi bản upstream đã vá ở nhánh xa.
  - Ngày `Last-Modified` trên kho Red Hat không dùng làm mốc thời gian được, vì nhiều JAR mang cùng một ngày chuyển kho (28/11/2022).
  - Phép đo chưa đánh giá khả năng tiếp cận mã lỗi khi chạy, cũng chưa đánh giá công cụ của chính đồ án.
- **Script.** Toàn bộ script nằm trong [pilot/direct_audit/](../pilot/direct_audit/). [report_numbers.py](../pilot/direct_audit/report_numbers.py) tính lại mọi con số trong báo cáo này từ các CSV.

## Dữ liệu

- [Thư viện nhúng, phép đo rộng](../pilot/results/direct_audit_embedded_broad.csv)
- [Thư viện nhúng, năm họ dấu lớp](../pilot/results/direct_audit_components.csv)
- [Danh mục từng JAR và SHA-256](../pilot/results/direct_audit_inventory.csv)
- [Netty/Flink](../pilot/results/direct_audit_netty.csv)
- [Backport, JAR rời và rootfs thiếu `.list`](../pilot/results/direct_audit_backports.csv)
- [Backport, rootfs có dữ liệu dpkg](../pilot/results/direct_audit_owned_rootfs.csv)
- [Backport, container thật](../pilot/results/direct_audit_docker_check.csv)
- [Đối chiếu source patch](../pilot/results/direct_audit_source_patches.csv)
- [Red Hat: 83.354 cặp bản build–advisory bị gắn cờ](../pilot/results/redhat_flagged.csv) và [trạng thái theo VEX](../pilot/results/redhat_flagged_vex.csv)
- [Red Hat: xác minh bytecode và kết quả quét, nhóm A/B](../pilot/results/redhat_backport_scored.csv) · [so sánh theo phương thức](../pilot/results/redhat_method_check.csv) · [mẫu ngẫu nhiên](../pilot/results/redhat_random_scored.csv)
- [Các con số của báo cáo](../pilot/results/direct_audit_report_numbers.json)
- [Phiên bản và snapshot](../pilot/results/direct_audit_run.json)
- Gói bằng chứng cục bộ gồm đầu ra gốc và lệnh chạy: `pilot/work/direct_audit/evidence.zip` (không commit)
