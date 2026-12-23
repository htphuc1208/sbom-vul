# Kiểm định tính đúng đắn của pipeline

Ngày 23/12/2026. Đối tượng: commit `3b8089b`, nhánh `main`.

**Cách đọc nhãn bằng chứng**

- **[Quan sát]**: tôi đã chạy và thấy kết quả.
- **[Suy luận]**: rút ra từ code hoặc số liệu, chưa chạy trực tiếp.
- **[Giả thuyết]**: hợp lý nhưng chưa kiểm chứng.

Script và kết quả thô nằm ở [pilot/audit_pipeline_correctness](../pilot/audit_pipeline_correctness). Trong lúc kiểm định, tôi không sửa code sản phẩm, không ghi đè kết quả cũ, không commit.

---

## Cập nhật: đã sửa F-01 đến F-06, F-14, F-15 và F-20

Sửa ngày 23/12/2026, đã nằm trong commit `919ad07`; riêng phần Studio của F-06 nằm trong commit sau đó. Các mục A-J bên dưới mô tả `3b8089b`, trước khi sửa; số dòng trong liên kết cũng theo bản đó. Riêng bảng cổng G3, danh sách H.1 và các mục H.2.6, H.2.7 đã được cập nhật.

### Đã đổi gì

| Phần | Trước | Sau |
|---|---|---|
| R2 (F-04) | Một method khớp bản vá là đủ | Mọi lớp mà bản vá thay đổi phải có mặt, và mọi method trong chữ ký phải khớp bản vá. Method bị thiếu cũng chặn kết luận, trừ khi có method cùng tên đã khớp (nhánh khác dùng tham số khác) |
| R4 (F-03) | Thiếu lớp thì báo an toàn | Mặc định "cần xem". Chỉ mở bằng `verify --allow-absence-clear`, và finding phải ghi phiên bản. `hunt`, `scan-image` và Studio không bao giờ dùng R4 để xóa cảnh báo |
| Phần không đọc được (F-02) | Bỏ qua im lặng | Có lớp hỏng, JAR con hỏng, lồng 2 cấp, WAR/ZIP bên trong hoặc file nén đổi đuôi thì không quy tắc nào được báo an toàn (`R5_UNREAD_ABSTAIN`) |
| VEX (F-01) | Gộp theo tên thư viện | Mỗi tên + phiên bản có một kết luận, bản xấu nhất thắng, chi tiết từng file nằm trong `detail`. File có cùng thư viện nhưng chưa kiểm tra cũng giữ cảnh báo |
| `verify` trên thư mục | Mọi CVE với mọi JAR | Bỏ kết quả của JAR không chứa thư viện, trừ khi không JAR nào chứa; danh sách nằm ở `library_not_in_jar` |
| Ngữ nghĩa VEX (F-14) | `protected_at_runtime`, thiếu `action_statement` | Backport là `resolved_with_pedigree` / `fixed`; `affected` có `action_statement` |
| Ghi chú triage (F-15) | Theo CVE | Theo thư viện và CVE |
| Thư mục xuất | File VEX của lần chạy trước còn lại | Xóa file VEX cũ nếu lần này không có gì để xóa cảnh báo |

Khác với thiết kế C1: tôi không tạo `bom-ref` riêng cho từng bản sao, vì Trivy và Grype khớp theo tên và phiên bản nên vẫn không phân biệt được.

### F-20 (P0, phát hiện khi sửa): Trivy bỏ cảnh báo ngẫu nhiên khi có bất kỳ file VEX nào

- **[Quan sát]** SBOM ghi cùng một purl ở `metadata.component` và ở `components[]`. Với SBOM đó, Trivy 0.76.2 làm mất cảnh báo ở 4/8 lần chạy với VEX của ta và 6/8 lần với file VEX **rỗng**. Bỏ purl ở gốc thì giữ đủ 8/8.
- **Phạm vi:** file xuất ra mà người dùng tự đưa vào Trivy. Studio và các đánh giá đi qua `scanners.py`, nơi đã bỏ purl này từ trước, nên không bị ảnh hưởng.
- **Sửa:** `emitter.py` không ghi purl ở gốc nữa. Tên, nhóm và phiên bản vẫn còn, và purl vẫn có trong `components[]`.

### Kiểm tra lại

| Kiểm tra | Trước | Sau |
|---|---:|---:|
| An toàn sai trên fixture của kiểm định (`d2`, `d4b`, `d8`), cài đặt mặc định | 12 | **0** (còn 1 trước khi sửa F-05) |
| Tình huống VEX làm Trivy mất cảnh báo thật (5 tình huống, mỗi tình huống chạy 8 lần với OpenVEX; không file CycloneDX VEX nào được xuất) | có | **0** |
| JAR đã vá thật vẫn được Trivy xóa cảnh báo | có | có, 8/8 |
| Unit test | 158 | **231/231 đạt**, gồm cả 5 test API của Studio (199/199 sau F-05, 215/215 sau F-06 ở `scan-image`). 33 test mới cho C1/C2, 25 trong số đó hỏng trên engine cũ; 8 test mới cho F-05, 7 trong số đó hỏng trên engine ngay trước F-05; 16 test mới cho F-06 ở `scan-image`, bắt được cả 16 lỗi tôi cố ý cài vào engine; 16 test mới cho F-06 ở Studio, bắt được cả 23 lỗi cố ý |

- Nếu người dùng bật `--allow-absence-clear`, fixture "fork đổi tên lớp" vẫn bị báo an toàn. Phần trợ giúp của cờ này có cảnh báo.
- Với chữ ký chọn tay không có mã GHSA, Grype vẫn giữ cảnh báo của JAR đã vá. Sai về phía an toàn, có từ trước.

### Cái giá phải trả của C1 và C2 (chưa gồm F-05)

Chạy lại offline cùng một dữ liệu với engine cũ và mới. CVE của tập kiểm thử chính và tập dự trữ được loại trừ.

| Tập | Kết luận an toàn đúng: trước → sau | Mất | Có lỗi mà báo an toàn (trước → sau) |
|---|---:|---:|---:|
| Phát triển, nhãn không tranh chấp | 124 → 120 | 3,2% | 0 → 0 |
| Red Hat, nhãn `patched` | 21 → 19 | 9,5% | 0 → 0 (xem ghi chú) |
| E2E 79 JAR (`real`, đã gồm 30 JAR `heldout`) | 32 → 20 | **37,5%** | 0 → 0 |
| E2E 17 JAR (`blind_v5`) | 2 → 1 | 1 ca | 0 → 0 |

- Ghi chú Red Hat: theo nhãn thô, 4 bản `unpatched` được báo an toàn trước khi sửa và 3 bản sau khi sửa. Mục A đã nêu: Red Hat xác nhận cả bốn bản này đã vá, nên đó là nhãn sai, không phải an toàn sai.
- Trên phát triển và Red Hat, 9 trong 535 kết luận thay đổi, tất cả từ "an toàn" sang "cần xem". 28 backport Red Hat đã xác minh: 20 đúng / 4 sai / 4 cần xem thành **18 / 4 / 6**.
- **Tôi đã ước tính thiếu.** Mục A nói R4 đóng góp 0 trong 230 kết luận an toàn; con số đó không tính tập E2E. Trên 79 JAR, 9 trong 12 kết luận bị mất dựa vào R4. Phần lớn là JAR đã bị lược bớt lớp, nơi R4 đúng. Cờ `--allow-absence-clear` không lấy lại được ca nào trong 9 ca, vì dữ liệu không ghi phiên bản (8 ca) hoặc không chứng minh được bản đó từng có lớp (1 ca).
- Ba ca E2E còn lại mất vì R2 mới: một method không khớp rõ, hoặc JAR thiếu method mà bản vá có.

### F-05: đọc mọi commit vá

**Đã đổi gì**

| Phần | Trước | Sau |
|---|---|---|
| Commit được đọc | Dừng ở commit đầu tiên cho ra chữ ký, thử tối đa 3 commit mỗi nguồn | Mọi commit mà một nguồn nêu, tối đa 15 (0,4% advisory có nhiều hơn), gộp thành một chữ ký |
| Commit không đọc được, hoặc vượt quá 15 | Bỏ qua im lặng | JAR không được báo an toàn (`R5_FIX_UNREAD_ABSTAIN`); lần chạy online sau sẽ thử lại |
| JAR có trọn một commit nhưng commit khác thì chưa | An toàn, hoặc báo động | "Cần xem" (`R5_PARTLY_FIXED_ABSTAIN`), trừ khi JAR có nhiều bản sao của một lớp; khi đó bản xấu nhất vẫn quyết định |
| JAR giống hệt một bản chính thức đã vá ở mọi method mà bản vá chạm tới | Có thể bị chặn vì giống mã lỗi của nhánh khác | An toàn (`R2_SAME_AS_FIXED_RELEASE`) |
| Chữ ký đã lưu | `RESOLVER_VERSION = 6` | `7`: khi online, chữ ký cũ được dựng lại. Khi offline vẫn dùng được, nhưng không báo an toàn nếu advisory còn nêu commit khác |

**[Quan sát] Vì sao cần quy tắc thứ ba.** Bản đầu tiên của tôi chỉ gộp commit, và nó báo động sai trên `undertow-core 2.2.23.SP2` (CVE-2022-4492, CVE-2023-1108). Pull request 1457 của undertow gộp bản vá CVE với hai sửa lỗi không liên quan (UNDERTOW-2207, UNDERTOW-2252), còn Red Hat chỉ lấy phần CVE. Từ bytecode không thể biết commit còn thiếu có thuộc bản vá hay không, nên câu trả lời đúng là "cần xem". Trong mọi JAR bị báo `affected` ở hai tập, điều kiện này khớp đúng 4 ca. Cả 4 đều là bản Red Hat phát hành như đã vá; không ca nào có lỗi.

**Kết quả** (cùng dữ liệu như bảng trên; "trước" là engine đã có C1 và C2)

| | Trước | Sau |
|---|---:|---:|
| JAR chỉ có một trong hai commit (`d8`, tình huống 4) | an toàn, độ tin cậy 1,0 | **cần xem** |
| Phát triển: JAR có lỗi được báo `affected` | 113/162 | **115/162** |
| Phát triển: kết luận an toàn đúng | 120/180 | 115/180 |
| Phát triển: báo động sai | 0/180 | **1/180** |
| Red Hat, nhãn `unpatched`: báo `affected` | 56/74 | **60/74** |
| Red Hat, nhãn `patched`: an toàn / báo động sai / cần xem | 19 / 12 / 6 | 18 / 10 / 9 |
| 28 backport Red Hat đã xác minh: đúng / sai / cần xem | 18 / 4 / 6 | **17 / 2 / 9** |
| Cặp có chữ ký, phát triển (trong 83) và Red Hat | 65 và 109 | 65 và 109 |
| Tỷ lệ ca có kết luận, phát triển | 233/342 = 68,1% | 231/342 = 67,5% |
| Tỷ lệ ca có kết luận, Red Hat | 113/171 = 66,1% | 115/171 = 67,3% |
| E2E (79 + 30 + 17 JAR) | | kết luận và quy tắc giống hệt |

- **Tiêu chí của C4 đạt:** JAR vá một phần không còn được báo an toàn; độ phủ giảm 0,6 điểm phần trăm, dưới mức 2 điểm.
- Trong 535 ca, chỉ một ca chuyển **thành** an toàn: `quarkus-vertx-http 3.20.6.redhat-00004`, nhãn `patched`. Không ca có lỗi nào chuyển thành an toàn.
- **Một báo động sai mới:** `jackson-databind 2.17.0` / CVE-2020-36518. Lớp này đã được viết lại sau bản vá, và một method vẫn giống mã cũ (so khớp gần đúng). Bản 2.17.0 nằm ngoài khoảng ảnh hưởng của advisory. **[Suy luận]** Scanner so theo phiên bản sẽ không hỏi ca này. Tôi không thêm quy tắc riêng, vì chỉ có một ca để dựa vào.
- Năm kết luận an toàn đúng bị mất: `jackson-databind 2.15.4`, `spring-webmvc 5.0.4`, `xstream 1.4.16`, `log4j-core 2.12.4` và `2.24.0`.
- **Quy tắc được chỉnh trên chính hai tập này**, nên các con số trên không phải kết quả kiểm thử độc lập.

**Còn hở**

- Chỉ gộp commit của nguồn đầu tiên cho ra chữ ký. Nguồn sau (GHSA, NVD, Project KB, Debian) có thể nêu thêm commit mà tool không đọc.
- Liên kết SVN không đọc được và cũng không bị tính là "chưa đọc", ví dụ CVE-2014-0050 và CVE-2021-27807 trong tập phát triển.
- 42 trong 7.268 advisory trỏ tới đúng một commit bên trong pull request, nhưng tool đọc cả pull request.

### F-06: tìm CVE khi phiên bản chỉ là phỏng đoán

**Đã đổi gì** (ở `scan-image`; Studio ở mục sau)

| Phần | Trước | Sau |
|---|---|---|
| CVE được tìm | Chỉ CVE chạm vào phiên bản khớp nhất | **Mọi CVE của thư viện**, xếp theo mức hợp lý: (1) chạm vào phiên bản khớp nhất; (2) chạm vào một bản nằm giữa hai phiên bản lân cận trong DB; (3) còn lại |
| JAR tự khai báo phiên bản (`--verify-all-cves`) | Bỏ qua khai báo | Dùng cả phiên bản khai báo; không mở rộng thêm |
| Giới hạn số CVE mỗi JAR | 15, phần dư mất im lặng, cắt theo tên thư viện | 100, cắt nhóm kém hợp lý nhất của cả JAR trước. Phần dư ghi `not_checked` và có dòng cảnh báo |
| CVE nhóm (3) | Không có | Chỉ thành cảnh báo khi method **trùng khớp** bản lỗi. Còn lại nằm ở danh sách riêng `unlikely_cves`, không vào VEX |
| Mã chỉ **giống** bản vá (so khớp gần đúng), CVE thuộc nhóm (2) hoặc (3) | Không có | Không được báo an toàn (`R6_VERSION_UNSUPPORTED_ABSTAIN`) |
| Lỗi tái xuất hiện (R6) | So với phiên bản khớp nhất | So với mọi bản JAR có thể là |
| Advisory đã bị rút | Vẫn kiểm | Bỏ qua |

**[Quan sát] Thiết kế ban đầu của tôi không đạt.** Tôi chọn quy tắc trên 164 JAR cũ: chỉ lấy CVE giữa hai phiên bản lân cận. Trên mẫu mới nó đạt 84,5%, dưới mức 85%. Lý do: bản khớp nhất không phải lúc nào cũng là bản gần nhất, ví dụ `yamcs-core 5.9.4` khớp nhất với 5.13.2. Vì vậy phiên bản lân cận giờ chỉ dùng để **xếp thứ tự**, không dùng để loại. "Mọi CVE của thư viện" là phương án đã ghi sẵn ở mục C3 và được chấm trong cùng lần chạy đó, nhưng tôi chọn nó **sau khi** thấy kết quả của mẫu mới.

**Recall ở bước tìm CVE**, JAR phát hành có phiên bản không nằm trong DB

| Quy tắc | 164 JAR của kiểm định | Mẫu mới: 406 JAR, 238 thư viện chưa dùng |
|---|---:|---:|
| Trước: phiên bản khớp nhất | 208/666 = 31,2% | 363/863 = 42,1% [33,0-52,3] |
| Nhóm (1) và (2) | 587/666 = 88,1% | 729/863 = 84,5% [74,1-92,2] |
| **Sau: cả ba nhóm** | 594/666 = **89,2%** | 763/863 = **88,4%** [81,2-94,6] |
| Precision trước khi kiểm bytecode: trước → sau | 84,2% → 48,3% | 83,8% → 48,2% |
| Số CVE mỗi JAR: trước → sau | 1,5 → 7,5 | 1,1 → 3,9 |
| Thật sự được kiểm với giới hạn 15 / 100 mỗi JAR | 60,4% / 88,9% | 77,1% / 88,4% |

CVE thật còn sót đều thuộc JAR mà tool không nhận ra thư viện (20/164 và 48/406 JAR). Một JAR hỏng của mẫu mới không đọc được và không tính vào bảng.

**Kết luận bytecode**, 533 cặp JAR-CVE của hai mẫu đã có sẵn chữ ký, chạy offline

| CVE thuộc nhóm | Thật sự bị ảnh hưởng: báo `affected` / an toàn / cần xem | Không bị ảnh hưởng: báo động sai / an toàn / cần xem |
|---|---:|---:|
| (1), đã có từ trước | 142 / 0 / 19 | 4 / 14 / 19 |
| (2), mới | **111** / 0 / 17 | 1 / 42 / 81 |
| (3), mới | 4 / 1 / 0 | 0 / 34 / 44 |

- Phát hiện đúng tăng từ 142 lên **257 trong 294**; báo động sai từ 4 lên 5 trong 239. "Bị ảnh hưởng" lấy theo khoảng phiên bản của OSV.
- Không có hai quy tắc về mã chỉ giống, nhóm mới có thêm 3 báo động sai và 1 an toàn sai: `plexus-archiver 3.4.1` / CVE-2018-1002200, chỉ dựa vào một method khớp gần đúng. **Lỗi này vẫn còn** nếu người dùng đưa đúng phiên bản qua `verify`.
- Ca "an toàn" ở nhóm (3) là `r2dbc-mariadb 1.3.1` / CVE-2026-55860. JAR chứa đúng các method của bản vá, trùng từng byte. **[Suy luận]** Khoảng phiên bản của advisory rộng hơn thực tế.
- Hai quy tắc này được đặt ra sau khi xem chính các ca trên, nên bảng này **không phải** kết quả kiểm thử độc lập.

**Lệnh `scan-image` thật trên 10 uber-JAR** của nghiên cứu 3 (offline)

| | Trước | Sau |
|---|---:|---:|
| CVE trong báo cáo chính | 40 | 140 |
| Báo `affected` | 18 | 28 |
| Cần xem | 22 | 110 |
| Danh sách riêng `unlikely_cves` | - | 377 |

Không kết luận cũ nào mất hay đổi. Cả 10 cảnh báo mới nằm trong `wiremock-standalone 3.13.2`. File `PackageVersion` trong JAR cho biết Jackson thật là **2.20.1**, bản mà DB không có. Theo OSV, bản này có 16 CVE thật ở `jackson-core` và `jackson-databind`: trước chỉ liệt kê 4, giờ đủ 16 (12 báo `affected`, 4 cần xem). Trong 10 cảnh báo mới, 8 được OSV xác nhận; 2 không (`GHSA-mhm7-754m-9p8w`, và CVE-2026-8384 của Jetty 11.0.26), dù method trùng khớp bản lỗi.

**Cái giá:** nhiều CVE cần xem hơn, từ 22 lên 110 trên 10 uber-JAR. Phần lớn là CVE chưa có chữ ký. Mỗi CVE mới mất khoảng 7 giây khi cache trống (26 lần đo, trung vị 4,9 giây), sau đó dùng lại.

**Còn hở**

- `hunt` không bị lỗi này, vì nó không lọc theo phiên bản.
- F-07 chưa sửa: SBOM vẫn ghi phiên bản đoán như phiên bản thật, và `certain_in_db` vẫn sai như cũ.
- Thư viện không có trong DB, hoặc DB chỉ có bản fork (kịch bản E2 và F), vẫn cho danh sách rỗng.
- Advisory chỉ nêu thư viện cha thì không được tìm thấy, ví dụ CVE-2023-4043 của `parsson` và CVE-2019-16869 của Netty.

### F-06 trong Studio

Trước đây Studio hỏi scanner theo phiên bản đoán, nên CVE của phiên bản thật không hiện ra và trang kết quả không nói gì. Giờ Studio dùng đúng hàm tìm CVE và quy tắc kết luận của `scan-image`.

| | Trước | Sau |
|---|---|---|
| Thư viện chỉ đoán được phiên bản | Chỉ CVE của phiên bản đoán | Mọi CVE của thư viện, chia ba nhóm như trên |
| CVE nhóm (2) | Không có | Vào *Cần xem lại*, kèm các phiên bản có thể là bản thật và có lỗi đó |
| CVE nhóm (3) | Không có | Trùng khớp bản lỗi thì vào *Cần xem lại*. Còn lại nằm ở mục *Ít khả năng hơn*, không tính là cảnh báo và không vào file SBOM/VEX |
| Người dùng bấm xác nhận phiên bản đoán | Không cần lý do | Trang nói rõ bao nhiêu cảnh báo sẽ mất và bắt buộc ghi lý do. Cảnh báo có mã trùng bản lỗi vẫn ở lại |
| Chưa tra được (kết quả cũ, thiếu dữ liệu OSV) | Không báo | Trang nói danh sách có thể thiếu |
| Giới hạn | - | 100 CVE tra thêm mỗi JAR. CVE do scanner báo luôn được so mã; phần dư vẫn được liệt kê |

**[Quan sát]** Bốn JAR thật, chạy offline, chỉ OSV-Scanner, dữ liệu OSV đã bỏ các CVE bị khóa:

| JAR | Cảnh báo | Cần sửa | Thêm: mã trùng hoặc rất giống bản lỗi | Thêm: chưa kết luận | Mục *Ít khả năng hơn* |
|---|---:|---:|---:|---:|---:|
| `wiremock-standalone 3.13.2` | 18 → 61 | 8 → 8 | 9 | 34 | 95 |
| `shiro-all 1.13.0` | 7 → 13 | 1 → 1 | 0 | 6 | 11 |
| `flink-shaded-netty` | 66 → 68 | 8 → 8 | 1 | 1 | 0 |
| `activemq-all 6.4.0` | 2 → 2 | 0 → 0 | 0 | 0 | 1 |

- Không cảnh báo cũ nào mất hay đổi nhóm.
- 16 CVE thật của Jackson 2.20.1 trong WireMock: trước hiện 4, giờ đủ 16.
- So với `scan-image` trên ba JAR đã chạy cả hai (WireMock, Shiro, ActiveMQ), tính các thư viện chỉ đoán được phiên bản: cùng 185 CVE, 181 kết luận giống hệt. Bốn ca khác nhau đều do Studio có thêm chữ ký chọn tay, hoặc do lần chạy `scan-image` chạm giới hạn; Studio thấy mã trùng bản đã vá.
- Đã thử trên trình duyệt: nhập đúng phiên bản 2.20.1 cho `jackson-databind` thì scanner tự báo đủ 12 CVE thật.
- **Cái giá:** nhiều cảnh báo cần xem hơn, và phân tích WireMock (46 thư viện) chậm hơn, khoảng 26 giây lên 41 giây khi chữ ký đã có sẵn.
- **Còn hở:** phiên bản lấy từ `META-INF/DEPENDENCIES` được coi là JAR tự khai báo, nên không tra thêm, dù danh sách đó có thể khác mã thật trong JAR. `scan-image` không dùng danh sách này.

### Việc phải làm tiếp

1. ✅ **E2E P4 đã chạy lại với scanner trên cả ba tập** (23/12/2026, engine đã có C1, C2 và F-05; F-06 không đổi phần này). Kết quả giống nhau ở OSV, Trivy và Grype:

   | Tập | | Báo đúng | Báo động sai | Bỏ sót | Sạch đúng | Cần xem |
   |---|---|---:|---:|---:|---:|---:|
   | 79 JAR `real` | Trước C1/C2 | 37 | 0 | 0 | 38 | 4 |
   | | Sau | 37 | 0 | 0 | 34 | 8 |
   | 30 JAR `heldout` (nằm trong 79) | Trước C1/C2 | 11 | 0 | 0 | 19 | 0 |
   | | Sau | 11 | 0 | 0 | 19 | 0 |
   | 17 JAR `blind_v5` | Trước C1/C2 | 10 | 1 | 0 | 6 | 0 |
   | | Sau | 10 | 1 | 0 | 5 | 1 |

   "Bỏ sót 0" vẫn là kết quả thuận lợi: đánh giá này biết trước CVE đích và DB có sẵn bản thật (trừ 2 ca), xem mục B.5. Khi bỏ bản thật của 30 JAR ra khỏi DB thì OSV và Grype có 1 báo động sai (11/1/0/18/0), Trivy không có. Dữ liệu thô: [after_fix/audit](../pilot/results/after_fix/audit).
2. F-07 đến F-13 và F-16 đến F-19 chưa sửa.
3. **Cổng G3.5 không còn đạt trên Red Hat.** Cộng cả C1, C2 và F-05, kết luận an toàn đúng giảm từ 21 xuống 18 (14,3%); trên tập phát triển từ 124 xuống 115 (7,3%).
4. Engine đã đổi nên phải đóng băng lại trước khi dùng 38 CVE dự trữ.
5. ✅ Guide đã có số mới (mục "Audit of the whole pipeline"): Red Hat 17/28 thay cho 20/28, báo động sai 2 thay cho 4.

Script và kết quả thô: [after_fix](../pilot/audit_pipeline_correctness/after_fix).

---

## A. Tóm tắt

**Kiến trúc có nền tảng đúng không?** Đúng một nửa.

- **Phần kiểm tra bản vá đứng vững** khi đã biết thư viện, phiên bản và CVE. Trên tập kiểm thử chính: 0/37 ca có lỗi **được trả lời** bị báo an toàn (khoảng tin cậy 95%, Wilson: 0-9,4%), và 15 ca khác vào "cần xem". Tool có một lần báo an toàn sai thật: `spring-web 3.2.6` / CVE-2018-11039. Ca này thuộc nhóm nhãn tranh chấp nên không nằm trong 37 ca; tính cả nó là 1/38. Nguyên nhân (D9) đã được sửa sau khi chấm.
- **Phần câu hỏi nghiên cứu nhấn mạnh thì chưa đứng vững**: xử lý khi danh tính và phiên bản *không* khôi phục được chính xác. Pipeline chọn một phiên bản rồi coi đó là thật ở mọi bước sau.

**Năm phát hiện quan trọng nhất**

| | Phát hiện | Bằng chứng chính |
|---|---|---|
| 1 | File VEX xuất ra có thể làm Trivy **giấu cảnh báo thật** | Quét một thư mục có `commons-text 1.9` (dính Text4Shell) và một JAR không liên quan: Trivy từ 1 cảnh báo còn 0, dù chính tool đã kết luận `affected` |
| 2 | Khi DB thiếu phiên bản thật, **69% CVE thật không bao giờ được kiểm tra** | Recall ứng viên 208/666 = 31,2% trên 164 JAR |
| 3 | Quy tắc "thiếu lớp nghĩa là an toàn" (R4) dựa vào phiên bản đoán | Trong kết quả Docker và uber-JAR mới nhất của chính dự án, 23/24 lần R4 kết luận an toàn dựa trên sai thư viện hoặc sai phiên bản; ca còn lại không kiểm được. Cơ sở sai không có nghĩa kết luận nào cũng sai, nhưng một ca trái hẳn với advisory |
| 4 | Quy tắc "đã vá" (R2) bỏ qua bằng chứng ngược | Tool ghi `resolve: vulnerable` trong trace nhưng vẫn báo an toàn, độ tin cậy 1,0 |
| 5 | Đánh giá end-to-end cho tool biết trước CVE cần tìm | Chữ ký được dựng sẵn cho đúng CVE đích, và DB luôn có phiên bản thật ở tập 79 và 30 JAR |

**Nên làm gì trước:** sửa VEX theo từng JAR, siết R2 và tắt R4, rồi tìm CVE theo khoảng phiên bản. Hai việc đầu nhỏ và gần như không làm mất kết quả đúng nào: R4 đóng góp 0 trong 230 kết luận an toàn trên ba tập có nhãn.

**Những điều tôi nghi ngờ nhưng kiểm tra thấy ổn**

- D1 (đọc đủ các nhánh trong advisory) đã được sửa đúng và lan tới mọi nơi dùng advisory.
- Cờ `zero_leakage_verified` có `assert` thật đứng sau, không phải giá trị giả.
- Xerces trong `ldapbrowser` là phát hiện đúng (470/480 lớp).
- Bốn bản Red Hat bị ghi `unpatched` mà tool báo an toàn đều là tool đúng: Red Hat xác nhận đã vá.
- Trong 127 lần R2 kết luận an toàn trên dữ liệu thật, không có lần nào chứa bằng chứng ngược. Lỗi số 4 là lỗ hổng logic có thật, nhưng chưa thấy gây sai trên dữ liệu hiện có.

---

## B. Kiến trúc hiện tại

### B.1 Trạng thái repo

| Mục | Giá trị |
|---|---|
| Lúc bắt đầu | `2c49b09`, có thay đổi chưa commit ở `method_evidence.py`, `ondemand.py`, `trace.py` (sửa D9) |
| Trong lúc kiểm định | Một phiên khác commit các thay đổi đó thành `3b8089b`. Mã băm các file engine không đổi, nên kết quả vẫn áp dụng |
| Engine đã kiểm | SHA-256 `c8a717c8...`, `RESOLVER_VERSION = 5` |
| Tập kiểm thử chính | Chạy bằng engine **cũ hơn** (`2c49b09`, trước khi sửa D9) |
| Unit test | 139 test trên bản xuất sạch: 127 đạt, 12 bỏ qua do thiếu dữ liệu cục bộ, 0 lỗi |

### B.2 Sơ đồ

```mermaid
flowchart TD
    JAR["JAR / WAR / Docker image"] --> READ["1. Đọc và chuẩn hóa bytecode<br/>bytecode.py"]
    READ --> MATCH["2. Nhận dạng thư viện<br/>matcher.py + DB 4.985 JAR"]
    MATCH -->|"chỉ các phiên bản đồng hạng nhất"| CAND["3. Tìm CVE ứng viên<br/>OSV cục bộ"]
    USER["Người dùng hoặc scanner đưa CVE"] --> SIG
    CAND --> SIG["4. Dựng chữ ký bản vá<br/>ondemand.py"]
    SIG --> RULE["5. Quy tắc R1-R6<br/>method_evidence.py"]
    RULE --> EMIT["6. Xuất SBOM, VEX, SARIF<br/>emitter.py"]
    EMIT --> SCAN["7. Trivy, Grype, OSV-Scanner"]
    READ -. "lớp không đọc được bị bỏ im lặng" .-> RULE
    MATCH -. "phiên bản đoán được coi là thật" .-> RULE
    EMIT -. "trạng thái gộp theo tên thư viện" .-> SCAN
```

Ba đường nét đứt là nơi mất thông tin gây ra các lỗi nặng nhất.

### B.3 Từng bước

| Bước | Vào → ra | Thuật toán | Giả định | Thông tin bị bỏ | Khi thất bại | Code |
|---|---|---|---|---|---|---|
| Lấy JAR từ image | Image, tar, rootfs → JAR duy nhất theo SHA-256 | Áp dụng layer và whiteout | JAR có đuôi quen thuộc | Lỗi đọc JAR ở bước sau | Ghi vào `errors` | `container.py:60-353` |
| Đọc bytecode | JAR → mã băm lớp, method, triplet | PyNorm v5 | JAR con chỉ sâu 1 cấp, đuôi `.jar`, dưới 128 MB | Đích nhảy, đích `switch`, cờ truy cập, hằng của field | Bỏ qua im lặng | `bytecode.py:1204`, `1390`, `1631` |
| Nhận dạng | Mã băm → thư viện + phiên bản | Độ chứa có trọng số IDF, kiểu CENTRIS | DB có phiên bản thật | Khoảng cách tới ứng viên thứ hai | Không trả gì | `matcher.py:627`, `1004` |
| Tìm CVE | Thư viện + phiên bản → danh sách CVE | Lọc khoảng phiên bản trong OSV | Phiên bản đoán là đúng | CVE của các phiên bản lân cận | Danh sách rỗng | `cli.py:781-790` |
| Dựng chữ ký | CVE → dấu vân tay hai phía | Commit → method → cặp JAR trên Maven | Commit đầu tiên là đủ | Commit thứ hai trở đi | Lưu lý do vào cache | `ondemand.py:1294-1455` |
| Phán quyết | JAR + chữ ký → trạng thái | R1 đến R6 | Method khớp là đại diện | Method không khớp | `in_triage` | `method_evidence.py:709-990` |
| Xuất | Trạng thái → file | Gộp theo `group:artifact` | Mỗi thư viện có một trạng thái | JAR nào có trạng thái nào | - | `emitter.py:139-455` |

### B.4 Loại mã và tri thức

| Loại | Thành phần |
|---|---|
| Sản phẩm | `cli.py` (`verify`, `scan-image`, `hunt`), `studio/` |
| Nguyên mẫu nghiên cứu | Triplet, reachability, phát hiện obfuscation |
| Chỉ dùng cho benchmark | `pilot/`, `baselines.py`, `metrics.py` |
| Xử lý sau ở giao diện | `studio/triage.py`: chỉ xóa cảnh báo sau khi người dùng xác nhận |
| Chọn tay | 9 chữ ký trong `method_forms.json`, danh sách 4.985 JAR tham chiếu |
| Tự sinh | Chữ ký dựng khi cần, lưu ở `forms_cache.db` |

### B.5 Các đường chạy không giống nhau

| | `verify` | `scan-image` | `hunt` | Studio | Đánh giá E2E |
|---|---|---|---|---|---|
| Nguồn CVE | Người dùng hoặc scanner | OSV theo phiên bản đoán | Chỉ 9 chữ ký chọn tay | Scanner + chữ ký chọn tay | **Biết trước CVE đích** |
| Phiên bản dùng | Do người dùng đưa | Đoán | Đoán | Ưu tiên khai báo | DB có sẵn bản thật (trừ 2 ca) |
| Kiểm tra lỗi tái xuất hiện (R6) | Có | Có | **Không** | Không, với chữ ký chọn tay | Không |
| R4 được phép kết luận an toàn | Có | Có | Có | Có | Có |
| Cần người xác nhận | Không | Không | Không | **Có** | Không |

**Hệ quả:** kết quả E2E không đại diện cho `scan-image`, vốn là đường duy nhất tự tìm CVE cho thư viện ẩn.

---

## C. Ma trận năng lực

| Năng lực | Trạng thái | Bằng chứng | Giới hạn | Cần làm |
|---|---|---|---|---|
| Chuẩn hóa khác biệt JDK, debug, tên biến | Fully supported and validated | 8/8 fixture bằng nhau sau chuẩn hóa | Chỉ thử `javac` | Thêm ecj |
| Phân biệt thay đổi bảo mật | Partially supported | 16/21 thay đổi thân method phân biệt được | Mất đích nhảy và đích `switch` | C6 |
| Tìm thư viện ẩn, shading, relocation | Implemented but insufficiently validated | 347/374 JAR (92,8%) | Phần lớn JAR lấy từ kho của dự án; chưa hơn CENTRIS-style | Tập nhãn độc lập |
| Phiên bản chính xác khi DB có | Implemented but insufficiently validated | 251/309 đúng duy nhất; 292/309 có trong tập ứng viên | JAR gần như chính là JAR trong DB | Báo cáo tách riêng |
| Nhận ra phiên bản **không có** trong DB | Unsupported | 0/164 báo hiệu; 12/12 ca `certain_in_db=True` đều sai | - | C3 |
| Tìm CVE khi phiên bản không chắc | Incorrectly implemented | Recall 31,2% khi DB thiếu bản thật | - | C3 |
| Dựng chữ ký không cần biên dịch | Partially supported | 211/1.000 CVE (21,1%) | Xem điều kiện ở mục D.3 | C4, C5 |
| Kiểm tra bản vá khi biết thư viện, CVE | Implemented but insufficiently validated | 0/37 an toàn sai; 1/52 báo động sai | 55 CVE, dưới mục tiêu 60 | Tập mới sau khi sửa |
| Vá một phần, vá nhiều commit | Incorrectly implemented | Hai fixture bị báo an toàn, độ tin cậy 1,0 | Chưa thấy trong 127 ca thật | C2, C4 |
| Backport của nhà cung cấp | Implemented but insufficiently validated | Red Hat 17/28 đúng, 4 sai, 7 cần xem | 10/17 là một thư viện (Undertow) | Đa dạng thư viện |
| Kết luận từ việc thiếu lớp (R4) | Incorrectly implemented | 8 fixture và 1 ca có exploit bị báo an toàn | - | Tắt mặc định |
| Từ chối trả lời an toàn | Partially supported | Hoạt động trong R5, R6 | Mất ở bước đọc, nhận dạng, tìm CVE | C5 |
| SBOM CycloneDX 1.6 | Fully supported and validated | 0 lỗi schema trên các file đã thử | Phiên bản đoán ghi như phiên bản thật | C3 |
| VEX cho Trivy | Incorrectly implemented | Giấu cảnh báo thật | - | C1 |
| OpenVEX cho Grype | Partially supported | Giữ được cảnh báo trong các ca đã thử | Thiếu `action_statement`; trạng thái mâu thuẫn | C1 |
| Lợi ích E2E cho scanner | Not investigated / insufficient evidence | Số hiện có dùng CVE biết trước | - | C7 |
| Reachability | Partially supported | Không xóa cảnh báo, chỉ hạ mức | Dừng ở 30.000 nút rồi ghi "không tới được" | Đổi thành "không rõ" |

---

## D. Phát hiện

P0: có thể xóa nhầm một thành phần có lỗi. P1: có thể bỏ sót CVE hoặc làm mất giá trị một kết luận chính. P2: giảm độ chính xác, độ phủ, khả năng lặp lại. P3: kỹ thuật.

### D.1 Mức P0

#### F-01. VEX gộp theo tên thư viện nên giấu cảnh báo thật

- **Nguyên nhân:** trạng thái được gom theo `group:artifact` ([emitter.py:193](../sbom_recovery/emitter.py#L193)). File VEX dành cho Trivy chỉ chứa các dòng "không ảnh hưởng" và không kiểm tra mâu thuẫn ([emitter.py:354](../sbom_recovery/emitter.py#L354)). File cấu hình cho OSV-Scanner thì có kiểm tra ([emitter.py:407](../sbom_recovery/emitter.py#L407)).
- **Yếu tố làm nặng thêm:** `verify` trên thư mục kiểm tra **mọi** CVE với **mọi** JAR ([cli.py:302](../sbom_recovery/cli.py#L302), [cli.py:318](../sbom_recovery/cli.py#L318)). JAR không chứa thư viện sẽ được R4 báo "không có mã lỗi", và dòng đó áp cho cả thư viện.

**[Quan sát]** Trivy 0.76.2, Grype 0.122.1, CVE-2022-42889:

| Tình huống | Tool kết luận | Trivy không VEX | Trivy + VEX của ta | Grype + OpenVEX |
|---|---|---|---|---|
| `commons-text 1.9` + `commons-io 2.11.0` | affected / not_affected | 1 cảnh báo | **0** | giữ |
| Hai bản `commons-text 1.9`, một bản đã vá | affected / resolved | 1 cảnh báo | **0** | giữ |
| Như trên, qua `scan-image`, đã xóa metadata | affected / resolved | 1 cảnh báo | **0** | giữ |

Dùng OpenVEX với Trivy thì kết quả **phụ thuộc thứ tự JAR**: giữ khi JAR có lỗi được quét trước, giấu khi quét sau.

#### F-02. R4 coi "không đọc được" là "không có"

- **Nguyên nhân:** lỗi đọc file, JAR con hỏng, JAR lồng hai cấp và lớp không phân tích được đều bị bỏ qua ([bytecode.py:1669](../sbom_recovery/bytecode.py#L1669), `1695`, `1803`). R4 chạy khi danh sách lớp rỗng ([method_evidence.py:924](../sbom_recovery/method_evidence.py#L924)) và không xem `parse_errors` hay `nested_jars_truncated`, dù `analyze_jar` có đếm.

**[Quan sát]** Mã lỗi vẫn nằm trong JAR, tool vẫn báo `not_affected` với lý do `code_not_present`:

| Tình huống | Kết quả |
|---|---|
| Lớp hỏng định dạng | An toàn sai |
| Entry sai CRC | An toàn sai |
| JAR con bị cắt cụt | An toàn sai |
| JAR lồng 2 cấp (như EAR → WAR → JAR) | An toàn sai |
| WAR lồng bên trong | An toàn sai |
| JAR con đổi đuôi `.bin` | An toàn sai |
| Bản fork đổi tên lớp có lỗi | An toàn sai |
| Lỗi nằm ở lớp khác trong bản cũ, phiên bản không rõ | An toàn sai |

#### F-03. R4 dựa vào danh tính và phiên bản đoán, nên bản sửa D2 chưa trọn

D2 yêu cầu bản phát hành chính thức của phiên bản đang cài phải có lớp đó. Điều kiện này đúng khi biết phiên bản. Khi phiên bản do matcher đoán, tool kiểm tra nhầm bản phát hành.

**[Quan sát] Dữ liệu phát triển**, 212 ca có chữ ký, đổi thông tin phiên bản đưa vào:

| Phiên bản đưa vào | Có lỗi: báo lỗi / an toàn sai / cần xem | Không lỗi: an toàn / báo lỗi / cần xem |
|---|---|---|
| Đúng | 85 / **0** / 14 | 97 / 0 / 16 |
| Không có | 85 / **1** / 13 | 96 / 0 / 17 |
| Sai (thử nghiệm bất lợi: đưa bản tham chiếu phía bên kia) | 85 / **3** / 11 | 101 / 0 / 12 |

Ca an toàn sai khi không có phiên bản là `jackson-databind 2.7.2` / CVE-2018-19360, có exploit chạy được. Cả ba ca đều do R4. Dòng thứ ba là kiểm tra độ bền, **không phải** tỷ lệ lỗi thực tế.

**[Quan sát] Kết quả mới nhất của chính dự án** (`after_fix/fix2`): R4 báo an toàn 24 lần trong nhóm thư viện ẩn (18 Docker, 6 uber-JAR).

| Cơ sở của kết luận | Số lần | Ví dụ |
|---|---:|---|
| Sai thư viện | 10 | `groovy-3.0.25.jar` bị xét như một module Liferay |
| Sai phiên bản hoặc sai module | 13 | `kafka-clients-3.9.0.jar` bị xét như 4.1.1 |
| Không có metadata để kiểm | 1 | Kafka trong `StateMachineExample.jar` |

Cơ sở sai không đồng nghĩa kết luận sai. Ví dụ, Kafka 3.9.0 nằm ngoài khoảng có lỗi (từ 4.1.0), nên "an toàn" vẫn đúng, chỉ là đúng nhờ may mắn. Tôi chưa rà kết luận của cả 24 ca.

Một ca **trái với advisory**: `cassandra-driver-core-3.12.1-shaded.jar` chứa Netty 4.1.94 (ghi trong `pom.properties` của các module Netty cùng JAR). Advisory liệt kê 4.1.94 là có lỗi CVE-2025-25193. Tool đoán 4.1.117 rồi báo `not_affected`. Đây đúng là kiểu lỗi D2b mà dự án đã sửa cho Kafka, nhưng chỉ sửa được khi biết phiên bản thật.

**R4 có đáng giữ không?** Trên ba tập có nhãn, R4 đóng góp **0** kết luận an toàn: 0/97 (phát triển), 0/101 (kiểm thử chính), 0/32 (Red Hat). Lợi ích đo được bằng không, còn rủi ro đã thấy.

#### F-04. R2 bỏ qua bằng chứng ngược trong cùng một lớp

- **Nguyên nhân:** nhánh `ef > 0 and ev == 0` ([method_evidence.py:779](../sbom_recovery/method_evidence.py#L779)) đứng trước các nhánh xét hook thiếu và triplet. Một method khớp bản vá là đủ để cả lớp được tính "đã vá", bất kể method khác. Kết quả còn ghi cứng `vuln_votes=0` ([method_evidence.py:874](../sbom_recovery/method_evidence.py#L874)).

**[Quan sát]** Bản vá sửa ba method. JAR chỉ vá `parse`, còn `resolve` vẫn có lỗi và bị sửa nhẹ:

```text
trace : parse -> fixed | resolve -> vulnerable | cap -> fixed
kết quả: not_affected, R2_CLEAN_FIXED_EXACT, độ tin cậy 1.0, "0 vulnerable, 2 fixed"
```

Hai biến thể khác cũng bị báo an toàn: method có lỗi bị đổi tên, và hai bản sao trong đó một bản chỉ vá một phần. Nếu `resolve` giữ **nguyên xi** bản lỗi thì R2 xử lý đúng.

**Chi phí của việc siết quy tắc**, đo trên 127 lần R2 kết luận an toàn (95 phát triển, 32 Red Hat):

| Điều kiện thêm | Số kết luận bị chuyển sang "cần xem" |
|---|---:|
| Không có method nào nghiêng về phía lỗi | **0** |
| Thêm: mọi method có mặt đều khớp bản vá | 6 |
| Thêm: không thiếu method nào của chữ ký | 12 |

Guide hiện ghi R2 "không kiểm tra mọi lớp thay đổi có trong JAR". Vấn đề rộng hơn thế: nó còn bỏ qua method mà chính nó đánh giá là có lỗi.

#### F-05. Chỉ đọc commit vá đầu tiên

- **Nguyên nhân:** vòng lặp dừng ở commit đầu tiên có method Java ([ondemand.py:1378](../sbom_recovery/ondemand.py#L1378)).
- **[Quan sát]** Advisory có hai commit, mỗi commit sửa một lớp. JAR chỉ có phần đầu vẫn được báo `resolved_with_pedigree`, độ tin cậy 1,0.
- **Quy mô:** 1.492 trong 3.803 advisory Maven có commit thì có từ hai liên kết trở lên (39%). **[Suy luận]** Nhiều trong số này là cùng một bản vá đưa lên nhiều nhánh, nên tỷ lệ thực sự nguy hiểm thấp hơn và chưa đo.

### D.2 Mức P1

#### F-06. Tìm CVE theo phiên bản đoán nên bỏ sót phần lớn CVE thật

- **Nguyên nhân:** `scan-image` chỉ giữ advisory chạm vào một trong các phiên bản khớp nhất ([cli.py:785](../sbom_recovery/cli.py#L785)). Bước kiểm tra bytecode phía sau **không thể cứu** CVE đã bị loại ở đây.

**[Quan sát]** JAR thật, đã biết phiên bản, dùng DB sản phẩm. Ngoặc vuông là khoảng 95% theo bootstrap từng thư viện:

| | DB **có** bản thật (309 JAR) | DB **thiếu** bản thật (164 JAR) |
|---|---:|---:|
| Tìm ra thư viện | 292/309 = 94,5% | 144/164 = 87,8% |
| Bản thật nằm trong tập ứng viên | 292/309 = 94,5% | **0/164** |
| Recall CVE, quy tắc hiện tại | 152/163 = 93,3% [88,9-97,0] | **208/666 = 31,2%** [22,3-42,9] |
| Precision CVE, quy tắc hiện tại | 152/168 = 90,5% | 208/247 = 84,2% |
| Recall nếu dùng khoảng giữa hai phiên bản lân cận trong DB | 93,3% | **587/666 = 88,1%** [78,6-95,3] |
| Số CVE phải kiểm mỗi JAR: hiện tại → khoảng | 0,5 → 1,0 | 1,5 → 6,5 |

Trong nhóm thiếu bản thật, 84/124 JAR có lỗi bị sót ít nhất một CVE thật, và 16 JAR nhận danh sách **rỗng**, trông như sạch.

**Khoảng cách với oracle:** nếu CVE được đưa sẵn, recall ứng viên là 100% theo định nghĩa. Vậy mọi đánh giá đưa sẵn CVE đang bỏ qua khoảng 69 điểm phần trăm ở nhóm này.

**Kịch bản A-F**, chạy qua `scan-image` thật. Phiên bản thật 1.4, CVE thật là X1 và X2:

| Kịch bản | Matcher trả về | CVE vào danh sách | Đúng | Thừa |
|---|---|---|---:|---:|
| Đối chứng: DB có 1.4 | 1.4 | X1, X2 | 2/2 | 0 |
| A. Chỉ có bản mới hơn | 1.6, 1.8 | X2, X3 | 1/2 | 1 |
| B. Chỉ có bản cũ hơn | 1.1 | X1, X4 | 1/2 | 1 |
| C. Đồng hạng 1.3 và 1.6 | 1.3, 1.6 | X1, X2, X3 | 2/2 | 1 |
| D. Biết thư viện, không rõ phiên bản | Không xảy ra được trong `scan-image`: luôn có một phiên bản | - | - | - |
| E. Có cả bản gốc và fork | bản gốc | X1, X2 | 2/2 | 0 |
| E2. DB chỉ có fork | fork | **rỗng** | 0/2 | 0 |
| F. Không biết thư viện | không có gì | **rỗng** | 0/2 | 0 |

E2 và F kết thúc với mã thoát 0 và không có cảnh báo nào. Ở F, báo cáo liệt kê 0 trên 1 JAR đã quét và không nói lý do.

#### F-07. Không có tín hiệu "phiên bản này không có trong DB"

- **Nguyên nhân:** matcher chỉ giữ các phiên bản có điểm bằng hệt nhau ([matcher.py:698](../sbom_recovery/matcher.py#L698), `1090`), không so với ứng viên thứ hai. `certain_in_db` chỉ cần một phiên bản và độ chứa từ 0,95 ([matcher.py:1110](../sbom_recovery/matcher.py#L1110)). `confidence_score` chính là độ chứa, chưa được hiệu chỉnh.
- **[Quan sát]** Trong 164 JAR thiếu bản thật: 12/12 lần `certain_in_db=True` đều sai, và 40/40 lần độ tin cậy từ 0,8 đều sai. Độ tin cậy cao ở đây nghĩa là "giống", không phải "đúng".
- **DB rất mỏng:** 2.199/2.212 thư viện có tối đa 3 phiên bản.

**Ca Flink/Netty.** JAR khai báo 4.1.100, matcher chọn 4.1.117. Nguyên nhân gốc là DB **không có** 4.1.100 cho `netty-common`, chỉ có 4.1.117, 4.1.118 và 4.2.22. Thuật toán không chọn nhầm giữa các bản có sẵn; nó không biết nói "tôi không có bản này". Hậu quả đo trên trường hợp tương tự là driver Cassandra với Netty 4.1.94:

| Module | Đoán | CVE thật | Tìm được |
|---|---|---:|---:|
| `netty-codec` | 4.1.135 | 3 | 1 |
| `netty-common` | 4.1.117 | 2 | 1 |
| `netty-handler` | 4.2.17 | 7 | 0 |
| `netty-codec-compression` | 4.2.15 | 1 | 0 |
| **Tổng** | | **13** | **2** |

#### F-08. Studio làm rơi thành phần của SBOM tải lên

- **Nguyên nhân:** vòng giữ lại thành phần gốc chỉ nhận **một** phiên bản cho mỗi thư viện ([domain.py:381](../studio/domain.py#L381)) và bỏ hệ sinh thái khác Maven.
- **[Quan sát]** Tải lên `commons-text 1.11.0`, `commons-text 1.9`, `gson`, `lodash`, `snakeyaml`. Xuất ra mất `commons-text 1.9` (bản có lỗi) và `lodash`. Cảnh báo của chúng biến mất ở phần "sau khi làm giàu".

#### F-09. Chuẩn hóa xóa đích nhảy và đích `switch`

- **Nguyên nhân:** lệnh nhảy chỉ giữ hướng, đích chỉ là dấu `TGT` không tên ([bytecode.py:1390](../sbom_recovery/bytecode.py#L1390)). `switch` chỉ giữ các khóa, không giữ nhánh tương ứng ([bytecode.py:1204](../sbom_recovery/bytecode.py#L1204)).

**[Quan sát]** 21 thay đổi thân method biên dịch bằng `javac 17`. Mười sáu thay đổi phân biệt được, gồm ngưỡng, hằng, chuỗi, điều kiện, lời gọi, exception và phạm vi `try`. Năm thay đổi **trùng mã băm chuẩn hóa**:

| Thay đổi | Ý nghĩa bảo mật |
|---|---|
| Lệnh bị đưa ra khỏi khối `if` lồng nhau | Kiểm tra quyền không còn bảo vệ lệnh đó |
| `break` trong ↔ `break` ngoài | Thoát sai vòng kiểm tra |
| Đổi thân hai `case` | Cho phép ↔ từ chối |
| Chuyển một `case` sang nhóm khác | Như trên |
| `lookupswitch` đổi nhóm | Như trên |

- **Không thấy cả ở mã băm thô:** `synchronized`, `public`/`private`, annotation, giá trị hằng của field.
- **Tần suất thật:** trong 392 chữ ký đã có, 17/2.296 method khác nhau ở mã thô nhưng giống sau chuẩn hóa (7 CVE). Tôi chưa xác định bao nhiêu do lỗi này, bao nhiêu do khác biệt trình biên dịch.
- **Hậu quả thường gặp là an toàn:** tool không có bằng chứng nên từ chối. Nhưng **[Suy luận]** một bản vá lại sai kiểu này sẽ trùng mã băm với bản vá đúng và được báo an toàn.

#### F-10. Đánh giá end-to-end không trả lời câu hỏi end-to-end

| Vấn đề | Bằng chứng |
|---|---|
| CVE đích được biết trước | Chữ ký dựng từ `fam["cve"]` và `fam["methods"]` ([eval_e2e.py:235](../pilot/eval_e2e.py#L235)); chỉ chấm CVE đó |
| DB luôn có bản thật | Bản thật nằm trong tập ứng viên 52/52 và 20/20; tập 17 JAR là 7/9 |
| "Zero-leakage" chỉ so SHA-256 của JAR | Không loại rò rỉ về thư viện, CVE và phiên bản. Nhãn "Zero-Oracle" trong ba báo cáo E2E là **không đúng** |
| Ba scanner không phải ba lần xác nhận | Ma trận TP/FP/FN của OSV, Trivy và Grype giống hệt nhau ở mọi phương pháp |
| Không hơn baseline ở phần nhận dạng | B3, B4, B5 và P1-P3 đều đạt recall 1,0 trên tập 79 và 17 JAR |

Khác biệt về cảnh báo của P4 so với P3 chỉ là báo động sai: từ 6 xuống 0 (79 JAR), từ 1 xuống 0 (30 JAR), từ 2 xuống 1 (17 JAR). Phần giảm này đến hoàn toàn từ chữ ký dựng sẵn cho CVE đích.

#### F-11. Thất bại im lặng ở nhiều bước

| Nơi | Điều bị mất | Code |
|---|---|---|
| JAR lỗi khi đọc danh tính | Không có dòng nào trong báo cáo | `cli.py:718` |
| JAR không có lớp đủ thông tin | Như trên | `cli.py:755` |
| Quá 15 CVE mỗi JAR | Phần còn lại bị cắt, không ghi | `cli.py:783` |
| Thiếu file OSV cục bộ | Trả danh sách rỗng, không cảnh báo | `ondemand.py:549` |
| Thư viện khai báo trong metadata | Mặc định không được kiểm tra, không ghi rõ | `cli.py:779` |

### D.3 Mức P2 và P3

| ID | Mức | Phát hiện | Bằng chứng |
|---|---|---|---|
| F-12 | P2 | Lỗi mạng tạm thời được lưu như sự thật | **[Quan sát]** Tải patch hỏng một lần thì ghi vĩnh viễn "bản vá không sửa method Java". Ở nghiên cứu 1.000 CVE, 36 chữ ký chỉ xuất hiện khi chạy lại, và 19 trong đó từng bị ghi lý do này |
| F-13 | P2 | Thống kê không cùng định nghĩa và đếm trùng | Mục E.2. 31 dòng uber-JAR "mọi scanner bỏ sót" chỉ là **27** cặp JAR-CVE, vì `protobuf-java` và `protobuf-javalite` bị đếm hai lần. Một số "thư viện ẩn" có tên ngay trên file, như `gson-2.2.4.jar` |
| F-14 | P2 | VEX sai ngữ nghĩa | OpenVEX trạng thái `affected` thiếu `action_statement` bắt buộc. Bản vá xuất thành `protected_at_runtime` (Trivy), trong khi thực tế là mã đã được sửa |
| F-15 | P2 | Ghi chú triage gắn theo CVE, không theo thư viện | **[Quan sát]** Ghi chú cho thư viện A đổi luôn trạng thái của thư viện B có cùng CVE ([scanners.py:144](../sbom_recovery/scanners.py#L144)) |
| F-16 | P2 | Các nghiên cứu dùng OSV snapshot và engine khác nhau | Red Hat dùng snapshot khác (`3dddd13e` so với `d55fcc55`); 1.000 CVE dùng engine Round 1; tập kiểm thử chính dùng `2c49b09` |
| F-17 | P3 | Reachability dừng ở 30.000 nút rồi ghi `UNREACHABLE_STATIC`; docstring ghi "sound" | Không xóa cảnh báo, chỉ hạ mức SARIF |
| F-18 | P3 | `hunt` chỉ xét 9 chữ ký; thư viện khác hiện "-" | `cli.py:457-495` |
| F-19 | P3 | So sánh phiên bản không theo chuẩn Maven (`2.15.0-rc1` lớn hơn `2.15.0`) | 580/7.268 advisory có ít nhất một phiên bản lệch. Danh sách phiên bản tường minh của OSV bù phần lớn |

**Điều kiện chính xác để nói "không cần biên dịch".** Tất cả phải đúng:

1. OSV có advisory cho đúng tên Maven.
2. Tìm được commit vá.
3. Bản vá sửa ít nhất một thân method Java, không phải chỉ cấu hình, hằng, annotation hay ngôn ngữ khác.
4. Có cặp phiên bản lỗi và đã vá cùng nhánh.
5. Cả hai JAR tải được từ Maven Central.
6. Method còn khác nhau sau chuẩn hóa.

Trên 1.000 CVE, mỗi điều kiện loại đi: 410 (điều kiện 1-2), 136 (3), 41 (4), 147 (5), 54 (6). Còn 212, trong đó 211 dùng được.

### D.4 Kiểm tra các thay đổi gần đây

| Thay đổi | Kết luận |
|---|---|
| D1, nhiều nhánh trong advisory | **Đúng và đã lan đủ.** Mọi nơi đọc advisory dùng `_merged_affected_entry`. Thêm 10 chữ ký, không mất chữ ký nào |
| D2, thiếu lớp | **Đúng khi biết đúng phiên bản; chưa trọn** khi phiên bản không rõ hoặc đoán sai (F-02, F-03) |
| Hủy cache cũ | **Đúng khi online.** Khi offline, chữ ký của engine cũ vẫn được dùng và chỉ ghi `cached` ([ondemand.py:1236](../sbom_recovery/ondemand.py#L1236)) |
| 9 chữ ký chọn tay | **Đã có** `vuln_ref_classes`. Chưa có `shared_class_hashes` của D9; hệ quả chỉ là từ chối nhiều hơn |
| Tham chiếu chéo nhánh | Nếu một JAR tải hỏng, cặp còn lại có thể khác nhánh, metadata vẫn ghi đủ nhánh và bị lưu lại. Trong fixture tool từ chối, không báo sai |

### D.5 Trả lời trực tiếp về chuẩn hóa và nhận dạng

**Chuẩn hóa** (mục tiêu A: cùng nguồn vẫn khớp; mục tiêu B: thay đổi bảo mật vẫn khác nhau)

| Câu hỏi | Trả lời |
|---|---|
| Bỏ những gì? | Số thứ tự constant pool, tên package, số slot biến cục bộ, thông tin debug, khác biệt nối chuỗi và class literal giữa các JDK, method synthetic/bridge, **đích nhảy và nhánh `switch`** |
| Bước nào có lý do? | Tất cả trừ mục cuối: 8/8 cách build cho cùng mã băm. Giữ `checkcast` là đúng, vì jNorm ở mức mạnh bỏ nó |
| Bước nào có thể mất ý nghĩa? | Đích nhảy và nhánh `switch` (F-09). Bỏ tên package có thể nhập hai lớp cùng tên khác package. **[Suy luận]**, chưa thấy ca thật |
| Nhận dạng và kiểm tra bản vá dùng chung một chuẩn hóa? | **Có.** Kiểm tra bản vá thử mã băm thô trước, rồi mã chuẩn hóa, rồi triplet |
| Chuẩn hóa mạnh giúp nhận dạng nhưng hại kiểm tra? | **Có, đúng ở năm thay đổi của F-09** |
| Có cần hai bộ riêng? | Không. Một mã băm bổ sung là đủ (C6) |

So với cách khác: mã băm thô giữ được cả năm thay đổi nhưng không khớp khi đổi JDK (nối chuỗi). jNorm chuẩn hóa qua Jimple, nhằm đo độ giống. DALEQ chứng minh hai lớp tương đương và giải thích được từng bước, nhưng cần đúng lớp tham chiếu để so. Tôi **không** chạy jNorm hay DALEQ trên 21 thay đổi này.

**Nhận dạng và phiên bản**

| Câu hỏi | Trả lời |
|---|---|
| Trả nhiều danh tính? | Có, nhiều thư viện mỗi JAR |
| Chỉ giữ phiên bản đồng hạng tuyệt đối? | Có. Bản kém hơn một chút bị bỏ và không ghi lại |
| Ngưỡng từ đâu? | Tối thiểu 3 lớp và độ chứa 0,10: đặt tay từ bản thử đầu, sau đó quét độ nhạy trên dữ liệu phát triển |
| Độ tin cậy đã hiệu chỉnh? | Chưa. Nó là độ chứa |
| Một phiên bản đoán sai có thành căn cứ chính thức? | **Có**: chọn CVE, chạy R4, và ghi vào SBOM |
| Nhận ra phiên bản ngoài DB? | Không (F-07) |
| Độ không chắc chắn truyền đi thế nào? | Chỉ truyền được các phiên bản **đồng hạng**: R4 và R6 xét tất cả chúng ([ondemand.py:1498](../sbom_recovery/ondemand.py#L1498)). Khả năng "phiên bản thật không nằm trong nhóm này" không được truyền đi |
| Phân biệt "không biết thư viện" với "biết thư viện, không rõ phiên bản"? | Không. Trường hợp đầu biến mất khỏi báo cáo; trường hợp sau nhận một phiên bản đoán |

| Trạng thái cần có | Danh tính | Phiên bản |
|---|---|---|
| Xác nhận | Metadata và bytecode cùng chỉ một thư viện | Khai báo, và bytecode không mâu thuẫn |
| Ước lượng | Chỉ bytecode, đạt ngưỡng | Suy ra từ bytecode, trả về một khoảng |
| Mơ hồ | Nhiều thư viện gần ngang nhau (fork) | Nhiều phiên bản đồng hạng |
| Không rõ | Không đạt ngưỡng | Khai báo và bytecode mâu thuẫn, hoặc không có cả hai |

Hiện code chỉ biểu diễn được một phần của hai dòng giữa.

---

## E. Bằng chứng thực nghiệm

### E.1 Chẩn đoán đã chạy

| Chẩn đoán | Kỳ vọng | Thực tế | File kết quả |
|---|---|---|---|
| 21 thay đổi bảo mật phải khác nhau | 21/21 | 16/21 | `d1_normalization` |
| 8 cách build phải giống nhau | 8/8 | 8/8 | `d1_normalization` |
| 11 mẫu bằng chứng cho R1-R5 | 0 an toàn sai | 3 an toàn sai | `d2_verdict_rules` |
| Chạy lại 364 ca phát triển, 171 ca Red Hat | Trùng bản ghi | **535/535 trùng** | `d3_replay_r2` |
| 14 tình huống thiếu lớp | 0 an toàn sai | 8 an toàn sai | `d4_class_absence` |
| VEX với scanner thật | Giữ cảnh báo | Trivy mất cảnh báo ở cả 3 | `d5_vex_scanners` |
| Tìm CVE trên JAR thật | Recall gần oracle | 93,3% / 31,2% | `d6_candidates*` |
| Đổi thông tin phiên bản | Không an toàn sai | 0 / 1 / 3 | `d7_version_*` |
| Lỗi mạng, nhiều commit | Không lưu sai, không an toàn sai | Cả hai đều sai | `d8_signature_construction` |
| Xuất từ Studio | Giữ đủ thành phần | Mất 2/5 | `d9_studio_export` |
| Nền tảng của R4 trong kết quả thật | Đúng thư viện, phiên bản | 23/24 sai, 1 không rõ | `d11_r4_clearances_real` |

**Bảng quyết định của R1-R6**

| Bằng chứng trong JAR | Phán quyết hiện tại | Suy ra được không? | Nên |
|---|---|---|---|
| Có method khớp chính xác bản lỗi | affected (R1) | Có, về mã; không nói về khai thác được | Giữ |
| Vừa khớp bản lỗi vừa khớp bản vá, cùng lớp | in_triage (R5) | Đúng khi từ chối | Giữ |
| Một bản sao lỗi, một bản sao đã vá | affected (R1) | Có | Giữ, ghi rõ bản sao nào |
| Mọi method đều khớp bản vá | an toàn (R2) | Có, nếu chữ ký gồm **đủ** commit | Giữ + F-05 |
| Một phần khớp bản vá, phần kia nghiêng về lỗi | **an toàn (R2)** | **Không** | in_triage |
| Một phần khớp bản vá, phần kia không khớp | **an toàn (R2)** | **Không** | in_triage |
| Method của chữ ký không có trong lớp | **an toàn (R2)** | **Không chắc** | in_triage |
| Chỉ triplet nghiêng về lỗi | affected (R1) | Xấp xỉ | Giữ, độ tin cậy thấp |
| Chỉ lớp khớp bản vá | an toàn nếu mọi lớp thay đổi đều chứng minh được (R3) | Có, sau D9 | Giữ |
| Vá theo cách khác, refactor | in_triage (R5) | Đúng khi từ chối | Giữ |
| Lỗi từng tái xuất hiện | in_triage (R6) | Đúng khi từ chối | Áp dụng cho mọi đường chạy |

**Bảng quyết định của R4**

| Đọc JAR đầy đủ? | Bị obfuscate? | Phiên bản | Bản chính thức có lớp? | Hiện tại | Nên |
|---|---|---|---|---|---|
| Có | Có | bất kỳ | bất kỳ | in_triage | Giữ |
| Có | Không | Xác nhận | Có | an toàn | "Không thấy mã lỗi", cần người duyệt |
| Có | Không | Xác nhận | Không | in_triage | Giữ |
| Có | Không | **Đoán** | Có, theo bản đoán | **an toàn** | in_triage |
| Có | Không | **Không rõ** | Mọi bản tham chiếu có | **an toàn** | in_triage |
| **Không** | Không | bất kỳ | bất kỳ | **an toàn** | Lỗi phân tích |

**Mọi method sửa đổi có quan trọng như nhau không?** Hiện tại có: mỗi method một phiếu. Số trung vị là 3 method mỗi chữ ký, và 73/392 chữ ký có từ 10 method trở lên. Điều này không gây an toàn sai nếu R2 đòi *mọi* method, nhưng tạo báo động sai khi method không liên quan giống bản cũ.

**Bốn khái niệm cần tách trong luận văn:** có bản vá; có mã lỗi; CVE áp dụng cho sản phẩm; khai thác được khi chạy. Tool chỉ có bằng chứng cho hai khái niệm đầu.

### E.2 Các số đo, có tử số và mẫu số

**Vì sao có 16,5%, 20,1% và 21,1%?** Cùng 1.000 CVE, ba lần chạy. Tính lại từ CSV thô:

| Lần chạy | Status `resolved` | Có chữ ký dùng được | Tỷ lệ |
|---|---:|---:|---:|
| Đã công bố | 166 | 165 | **16,5%** |
| Code cũ, chạy lại | 202 | 201 | **20,1%** |
| Code mới (D1, D2) | 212 | 211 | **21,1%** |

- 16,5 → 20,1: chỉ do các lượt tải từng hỏng (36 CVE). Không phải do cải tiến.
- 20,1 → 21,1: do sửa lỗi (10 CVE).
- README và guide ghi **21,2%** vì đếm status, trong khi 16,5% đếm chữ ký dùng được. Nên dùng **211/1.000 = 21,1%** và một định nghĩa duy nhất.
- `RERUN_AFTER_FIX_2026-12-22.md` ghi "37 trong 47" chữ ký thêm là do lượt tải nay thành công. Con số đó trộn hai định nghĩa (165 và 212). Tính theo một định nghĩa là **36 trong 46**.

| # | Số đo | Kết quả | Mẫu số |
|---|---|---|---|
| 1 | Recall thành phần | 52/52; 20/20; 9/9 | JAR có thư viện nhúng (79; 30; 17 JAR) |
| | Precision thành phần | 52/61 = 85%; 20/20; 9/16 = 56% | Thư viện trả về |
| | CENTRIS-style | 52/83 = 63%; 20/35 = 57%; 9/16 = 56% | Như trên |
| 2 | Phiên bản đúng và duy nhất | 251/309 = 81,2%; 0/164 | JAR, tách theo DB có hoặc thiếu bản thật |
| 3 | Bản thật trong tập ứng viên | 292/309 = 94,5%; 0/164 | Như trên |
| 4 | Recall CVE ứng viên | 152/163 = 93,3%; 208/666 = 31,2% | CVE thật theo OSV |
| 5 | Độ phủ chữ ký | 211/1.000 = 21,1%; 55/102 = 53,9% | CVE ngẫu nhiên; CVE kiểm thử chính (nổi tiếng hơn) |
| 6 | Độ phủ quyết định | 193/409 = 47,2% | Mọi ca không tranh chấp |
| 7 | Đúng khi có trả lời | 88/89 = 98,9% | Ca độc lập có trả lời |
| 8 | An toàn sai / **mọi** ca có lỗi | 0/52 (cận trên 6,9%); 1/53 tính cả Spring | Ca độc lập có lỗi |
| 9 | An toàn sai / ca có lỗi **được trả lời** | 0/37 (cận trên 9,4%); 1/38 | Như trên, có trả lời |
| 10 | Recall có lỗi, CVE được đưa sẵn | 91/198 = 46,0% | Mọi ca có lỗi không tranh chấp |
| | Recall từ đầu đến cuối, tự tìm CVE | **Chưa đo** | - |
| 11 | Cảnh báo thêm đúng | 24 (Docker); 27 cặp JAR-CVE (uber-JAR) | Theo bytecode, không có nhãn độc lập |
| | Cảnh báo bỏ đúng | 0/332 (Docker); 17/28 backport (Red Hat) | - |

**[Suy luận]** Cận trên thô cho CVE ngẫu nhiên, coi hai bước là độc lập: 93,3% × 21,1% ≈ 20% khi DB có bản thật, và 31,2% × 21,1% ≈ 7% khi thiếu. Đây không phải số đo, chỉ cho thấy bậc độ lớn.

### E.3 Giá trị của từng tập dữ liệu

| Tập | Dùng được để nói gì | Vấn đề |
|---|---|---|
| Kiểm thử chính, 102 CVE | Kết quả độc lập tốt nhất | Đã dùng một lần; engine trước D9; 55 < 60 CVE. Tôi kiểm tra: ngoài các file của chính bài kiểm thử và Jaralyzer, 102 CVE này chỉ xuất hiện trong ba danh sách Red Hat (33 CVE trong danh sách advisory, 6 trong kết quả của scanner khác), không có phán quyết nào của tool. File khóa nhãn đã ghi rõ ngoại lệ này |
| Phát triển, 82 CVE | Chẩn đoán, chọn quy tắc | Đã nhìn thấy |
| 1.000 CVE | Độ phủ chữ ký | "Độ chính xác" đo trên bản phát hành lân cận, gần với tự so sánh |
| Vul4J | So sánh khi được cho bản vá | Patch cho sẵn, chữ ký gần như từ chính cặp kiểm thử |
| Red Hat | Backport thật, nhãn của nhà cung cấp | Đã dùng để tìm lỗi; 10/17 thành công là Undertow |
| Debian, 34 cặp | Backport thật | Nhỏ; 17/34 có chữ ký |
| Docker, uber-JAR | Mức phổ biến | Không có nhãn thật; phần "đã xóa" dựa vào R4 |
| 79 và 30 JAR | Kiểm tra hồi quy | Có biến thể tự tạo; DB có sẵn bản thật |
| 17 JAR "mù" | Rất ít | Quá nhỏ; bằng CENTRIS-style |

**Baseline:** chỉ Jaralyzer được chạy bằng công cụ của tác giả, và Jaralyzer tốt hơn: 10 CVE hơn, 0 kém, 12 hòa, trên 22 CVE. "Jaralyzer-style", "CENTRIS-style" và "Unshade" trong bảng E2E là bản cài lại và phải gọi đúng như vậy.

### E.4 Giới hạn của kiểm định này

- JAR ở mục F-06 lấy từ kho của dự án, nghiêng về thư viện có CVE. Nhóm "DB có bản thật" gần như tự so với chính nó nên là cận trên. "CVE thật" lấy theo OSV.
- Mẫu bị giới hạn theo thời gian chạy (khoảng 50 giây mỗi tiến trình), chọn ngẫu nhiên với seed cố định.
- Kết luận về Cassandra/Netty dựa vào advisory; tôi không chạy exploit.
- Không chạy lại phần online, nghiên cứu 1.000 CVE, Docker hay E2E đầy đủ. Số liệu của chúng được tính lại từ file thô.
- Không đọc hết `trace.py`, `metrics.py`, `studio/bootstrap.py`, `studio/research.py` và phần lớn script trong `pilot/`. 12 unit test bị bỏ qua vì thiếu dữ liệu.
- Loại 140 CVE khóa khỏi mọi chẩn đoán; không chấm lại tập kiểm thử và không nêu tên CVE dự trữ.

---

## F. Kiến trúc đề xuất

### F.1 Nguyên tắc

Mọi bước trả về **kết quả kèm mức chắc chắn và lý do**. Bước sau không được biến "đoán" thành "biết". Chỉ xuất "an toàn" khi cả chuỗi đều được chứng minh.

```mermaid
flowchart TD
    JAR["JAR"] --> READ["Đọc bytecode<br/>+ danh sách phần không đọc được"]
    READ --> ID["Danh tính: xác nhận / ước lượng / mơ hồ / không rõ"]
    ID --> VER["Phiên bản: khai báo / suy ra<br/>hoặc KHOẢNG phiên bản"]
    VER --> CAND["CVE chạm vào bất kỳ điểm nào trong khoảng"]
    CAND --> SIG["Chữ ký từ MỌI commit vá"]
    SIG --> RULE["Phán quyết cho từng bản sao<br/>trong từng JAR"]
    RULE --> GATE{"Đủ bằng chứng<br/>để xóa cảnh báo?"}
    GATE -->|"Đủ"| CLEAR["fixed / not_affected<br/>gắn với SHA-256 của JAR"]
    GATE -->|"Thiếu"| REVIEW["under_investigation<br/>+ lý do cụ thể"]
```

### F.2 Trạng thái nội bộ

Bốn trạng thái VEX (`affected`, `fixed`, `not_affected`, `under_investigation`) **đủ để xuất** nhưng **không đủ để phân tích**. Bên trong cần giữ thêm:

| Trạng thái nội bộ | Xuất thành |
|---|---|
| `analysis_failed` (không đọc hết JAR) | under_investigation |
| `identity_unknown` | Dòng riêng trong báo cáo, không phải "sạch" |
| `version_not_in_db` | under_investigation |
| `no_signature` + lý do | under_investigation |
| `fetch_failed` (tạm thời, không lưu cache lâu dài) | under_investigation |
| `evidence_conflict` | under_investigation |

**Đánh đổi:** nhiều ca "cần xem" hơn, đổi lấy ít an toàn sai hơn. Phần đo được là nhỏ: siết R2 chuyển 6-12 trên 127 kết luận, bỏ R4 không mất kết luận đúng nào trên các tập có nhãn. Phần tăng lớn nhất đến từ tìm CVE theo khoảng, từ 1,5 lên 6,5 CVE mỗi JAR ở nhóm thiếu bản thật.

### F.3 Các cải tiến cần làm

Công sức: **S** là một hàm, **M** là vài hàm trong 1-3 file, **L** là module hoặc bộ dữ liệu mới.

#### C1. VEX gắn với từng JAR (sửa F-01, F-14, F-15)

| Mục | Nội dung |
|---|---|
| Thiết kế | Khóa là (SHA-256 của JAR, đường dẫn, thư viện, CVE). Mỗi bản sao có `bom-ref` riêng. Dòng "an toàn" chỉ được xuất cho scanner khi **mọi** bản sao cùng tên và phiên bản đều an toàn. `verify` chỉ xét JAR thực sự chứa thư viện |
| Vì sao hiệu quả | Trivy khớp theo tên và phiên bản, nên không thể phân biệt hai bản sao. Khi không phân biệt được thì phải giữ cảnh báo |
| Phương án khác | Chỉ dùng OpenVEX: không đủ, vì kết quả phụ thuộc thứ tự |
| Rủi ro mới | Bớt giảm báo động sai khi có bản sao lẫn lộn |
| Sửa ở đâu | `emitter.py`, `cli.py:302-340`, `scanners.py:144-176`. Công sức M |
| Test và chạy lại | Bốn tình huống ở `d5_vex`, đảo thứ tự JAR; chạy lại E2E P4 |
| Tiêu chí đạt | Không tình huống nào làm mất cảnh báo của JAR đang `affected`. OpenVEX hợp lệ theo đặc tả |
| Giá trị nghiên cứu | Vừa: cách VEX hoạt động khi tên và phiên bản không đủ để định danh |

#### C2. Chỉ kết luận an toàn khi bằng chứng đầy đủ (sửa F-02, F-03, F-04)

| Mục | Nội dung |
|---|---|
| Thiết kế | R2 cần: có ít nhất một method khớp bản vá, **không** method nào nghiêng về lỗi, mọi method có mặt đều khớp. R4 mặc định trả `under_investigation`; chỉ mở khi đọc đủ JAR **và** phiên bản được xác nhận |
| Phương án khác | Cho điểm trọng số từng method: phức tạp hơn và cần dữ liệu hiệu chỉnh chưa có |
| Rủi ro mới | Thêm ca cần xem; đã đo 6/127 |
| Sửa ở đâu | `method_evidence.py:777-795`, `859`, `924`; `bytecode.py:1631-1697` trả về lỗi đọc. Công sức S-M |
| Test và chạy lại | `d2`, `d4`; phát triển, Red Hat, Docker |
| Tiêu chí đạt | 0 an toàn sai trên `d2` và `d4`; mất không quá 6/127 kết luận |
| Giá trị nghiên cứu | **Cao**: quy tắc rõ ràng, kiểm chứng được, về khi nào được phép xóa cảnh báo |

#### C3. Khoảng phiên bản và tìm CVE theo khoảng (sửa F-06, F-07)

| Mục | Nội dung |
|---|---|
| Thiết kế | (1) Nếu khớp không trọn, trả khoảng giữa hai phiên bản lân cận trong DB thay vì một phiên bản. (2) Lấy mọi CVE chạm vào khoảng. (3) Phiên bản khai báo và phiên bản suy ra được giữ riêng; mâu thuẫn thì báo. (4) SBOM ghi `version` chỉ khi được xác nhận, còn lại ghi trong `evidence` |
| Bằng chứng | Recall 31,2% → 88,1% trên 164 JAR |
| Phương án khác | Lấy mọi CVE của thư viện: recall 89,2%, precision 48,3%, gần như bằng khoảng. **Đơn giản hơn, nên làm trước.** Mở rộng DB: có ích nhưng không bao giờ đủ |
| Rủi ro mới | Nhiều CVE phải kiểm hơn (khoảng 4 lần ở nhóm thiếu); precision còn 55% trước khi kiểm bytecode |
| Sửa ở đâu | `matcher.py:698-716`, `1090-1110`, `cli.py:781-800`. Công sức M |
| Test và chạy lại | `d6`, `d15`; Docker và uber-JAR |
| Tiêu chí đạt | Recall ≥ 85% trên một mẫu **mới**. Không ca nào có phiên bản ngoài DB mà ghi "chắc chắn" |
| Giá trị nghiên cứu | **Cao nhất**: đây là phần trả lời trực tiếp câu hỏi nghiên cứu |

#### C4. Dùng mọi commit vá (sửa F-05)

| Mục | Nội dung |
|---|---|
| Thiết kế | Đọc mọi commit. Commit cùng nhánh thì hợp lại; commit khác nhánh thì tạo chữ ký riêng từng nhánh. Nếu không phân biệt được thì đánh dấu "có thể thiếu phần" và không cho R2 kết luận |
| Rủi ro mới | Commit không liên quan làm chữ ký nhiễu, tăng số ca cần xem |
| Sửa ở đâu | `ondemand.py:1345-1390`. Công sức M |
| Test và chạy lại | `d8` tình huống 4; 1.000 CVE |
| Tiêu chí đạt | JAR vá một phần không được báo an toàn; độ phủ không giảm quá 2 điểm phần trăm |

#### C5. Không im lặng khi thất bại (sửa F-11, F-12)

| Mục | Nội dung |
|---|---|
| Thiết kế | Mỗi JAR quét được đều có một dòng: đã phân tích, không nhận ra, hoặc lỗi. Ghi số CVE bị cắt. Phân biệt "không tồn tại" (404) với "chưa tải được" và không lưu loại sau |
| Sửa ở đâu | `cli.py:712-800`, `ondemand.py:935-960`, `1314-1420`. Công sức S-M |
| Tiêu chí đạt | Tổng số dòng bằng số JAR; kịch bản E2 và F có thông báo; chạy lại sau lỗi mạng cho kết quả đúng |

#### C6. Mã băm riêng cho kiểm tra bản vá (sửa F-09)

| Mục | Nội dung |
|---|---|
| Thiết kế | Giữ nguyên bộ chuẩn hóa hiện có. Thêm **một** mã băm "kiểm tra": đánh số đích nhảy theo thứ tự xuất hiện, và ghi nhánh của từng `case`. Nhận dạng dùng mã cũ; R1 và R2 dùng mã mới |
| Phương án khác | Hai bộ chuẩn hóa đầy đủ: không cần, vì 16/21 thay đổi và cả 8 cách build đã đúng |
| Rủi ro mới | Trình biên dịch sắp khối khác nhau có thể làm mất vài kết quả khớp. Cần đo |
| Sửa ở đâu | `bytecode.py:1204-1219`, `1376-1394`; dựng lại chữ ký. Công sức M |
| Tiêu chí đạt | 21/21 khác, 8/8 giống; số quyết định trên tập phát triển giảm không quá 5% |

#### C7. Đánh giá end-to-end không cho biết trước CVE (sửa F-10, F-13, F-16)

| Mục | Nội dung |
|---|---|
| Thiết kế | Chạy `scan-image` thật trên JAR có build file khai báo thư viện nhúng. So **toàn bộ** tập CVE tìm được với oracle. Tách kết quả theo DB có hoặc thiếu bản thật. Đếm theo cặp JAR-CVE |
| Tiêu chí đạt | Có số đo 10 cho đường tự tìm CVE; một engine, một snapshot cho mọi bảng |
| Công sức | L |

**Studio (F-08):** dùng khóa thư viện + phiên bản và giữ mọi thành phần không phải Maven. Công sức S, sửa cùng C1.

### F.4 Đề xuất nào thực sự cần?

| Đề xuất trong yêu cầu | Kết luận |
|---|---|
| Chuẩn hóa riêng | **Cần một phần**: thêm một mã băm, không cần hai bộ |
| Nhận dạng nhiều ứng viên | **Cần cho phiên bản.** Cho thư viện thì đã có: matcher trả về mọi thư viện đạt ngưỡng |
| Truyền độ không chắc chắn của phiên bản | **Cần nhất** |
| Tìm CVE khi không rõ phiên bản | **Cần nhất** |
| Tham chiếu theo nhánh | **Đã có** (D1, D3). Chỉ còn trường hợp tải hỏng |
| Chọn method liên quan bảo mật | **Chưa cần.** Khi R2 đòi mọi method, chọn lọc chỉ giảm báo động sai. Để sau |
| Xử lý bằng chứng hỗn hợp | **Cần**, dưới dạng từ chối, không phải bỏ phiếu |
| Từ chối theo bằng chứng | **Cần** (C2, C5) |
| VEX theo từng JAR | **Cần** (C1) |
| Adapter riêng cho từng scanner | **Đã có.** Chỉ cần dùng chung một bước kiểm tra mâu thuẫn |

---

## G. Đánh giá khoảng trống nghiên cứu

### G.1 Công trình liên quan

Nguồn: **[TV]** đã đọc các đoạn liên quan trong toàn văn có sẵn ở `Tài liệu/`. **[TT]** chỉ đọc tóm tắt hoặc kết quả tìm kiếm.

| Công trình | Đã giải quyết | Còn lại cho đề tài này |
|---|---|---|
| Unshade, 2026 [TV] | Tìm thư viện ẩn bằng mã băm bytecode và **bổ sung vào SBOM**; 1.808 dự án GitHub. Cần tập lớp của thư viện nằm trọn trong JAR | Chứa một phần, bản sửa đổi, kiểm tra bản vá |
| CENTRIS, 2021 [[TT]](https://arxiv.org/abs/2102.06182) | Nhận dạng mã tái sử dụng có sửa đổi, tách mã riêng của từng dự án; precision 91%, recall 94% trên mã nguồn | Bytecode Java. Phần này của ta là **áp dụng lại** |
| TIVER, 2025 [TV] | Nhận dạng **nhiều phiên bản cùng tồn tại** trong C/C++ | Java bytecode; dùng độ không chắc chắn để tìm CVE |
| jNorm, 2024 [TV] | Chuẩn hóa bytecode qua Jimple | Ta viết lại bằng Python, không phải đóng góp mới |
| DALEQ, 2025 [[TT]](https://arxiv.org/abs/2508.01530) | So sánh bytecode **có giải thích** bằng Datalog; 265.690 cặp lớp | Không nhằm kiểm tra bản vá |
| PPT4J, 2024 [TV] | Kiểm tra bản vá Java, F1 98,5% trên 110 lỗ hổng | Giả định biết thư viện và patch |
| PScan, 2026 [TV] | Kiểm tra bản vá **khi bị obfuscate**, độ chính xác 97,1% | Nhận dạng, SBOM/VEX |
| Jaralyzer, 2026 [TV] | Phát hiện bản vá trong thư viện bị sửa đổi, không cần metadata, dùng bytecode | Từ chối trả lời và xuất VEX. **Nó trả lời nhiều hơn ta** |
| Eclipse Steady, 2020 [TV] | So AST với bản lỗi và bản vá | Cần mã nguồn hoặc giải mã ngược |
| JBomAudit, 2025 [TV] | Kiểm tra tính đầy đủ của 25.882 SBOM Java | Trạng thái bản vá |
| Rasheed và cộng sự, 2026 [TV] | Chỉ ra scanner xử lý VEX **không nhất quán** với thư viện ẩn và bản sao | F-01 là ví dụ cùng loại. Phải trích dẫn |

Tìm kiếm trên web không thấy công trình nào kết hợp kiểm tra bản vá, từ chối trả lời và VEX cho Java. **[Giả thuyết]** Đây có thể là khoảng trống, nhưng một lượt tìm kiếm không đủ để khẳng định "đầu tiên".

### G.2 Phân loại đóng góp

| Đóng góp | Loại | Tình trạng | Baseline công bằng | Kết quả nào sẽ bác bỏ |
|---|---|---|---|---|
| Chuẩn hóa, đối sánh, reachability | Kỹ thuật | Công trình trước đã giải quyết | jNorm, CENTRIS | - |
| Chữ ký từ cặp JAR phát hành, không biên dịch | Kỹ thuật, có giá trị thực tế | Có thật; độ phủ 21,1%. Jaralyzer cũng lấy JAR từ Maven Central | Jaralyzer bản tác giả | Độ phủ không hơn trên cùng tập CVE |
| Đo backport của nhà cung cấp | Thực nghiệm | Có thật, mẫu nhỏ | Scanner + VEX của nhà cung cấp | Thêm thư viện thì tỷ lệ xóa đúng không hơn scanner |
| Quy tắc từ chối ưu tiên an toàn | Phương pháp | **Chưa chứng minh**; quy tắc hiện tại vi phạm nguyên tắc của chính nó (F-02 đến F-05) | Cùng engine, không từ chối; ngưỡng đơn giản | Không giảm an toàn sai ở cùng độ phủ |
| Tìm và kiểm tra CVE khi phiên bản không chắc | Phương pháp | **Chưa cài đặt.** Tiềm năng cao nhất | "Lấy mọi CVE của thư viện"; chọn phiên bản tốt nhất | Không hơn cách đơn giản này ở cùng số CVE phải kiểm |
| Cải thiện scanner từ đầu đến cuối | Thực nghiệm | **Chưa chứng minh** (F-10) | Trivy/Grype + SBOM của Unshade | Số cảnh báo đúng thêm vào bằng Unshade |

**Giới hạn cơ bản, không sửa được bằng code:** CVE không có commit công khai (41% mẫu); bản vá không sửa method; bản vá viết lại theo cách khác; mã giống nhau nhưng không khai thác được. Với các ca này, "cần xem" là câu trả lời đúng.

**Cảnh báo về hướng C3.** Trong dữ liệu của tôi, "lấy mọi CVE của thư viện" đạt recall 89,2%, còn khoảng phiên bản đạt 88,1% với ít hơn 13% số CVE phải kiểm. Nếu đóng góp chỉ là khoảng phiên bản thì rất mỏng. Đóng góp thật phải là **cả chuỗi**: giữ độ không chắc chắn, dùng bytecode để thu hẹp, và chứng minh an toàn sai không tăng.

---

## H. Lộ trình

### H.1 Trước khi báo cáo bất kỳ kết quả nào

1. ✅ Đã sửa **F-01** (C1) và F-20. File VEX xuất ra trước bản sửa này không nên dùng.
2. ✅ Đã siết R2 và tắt R4 theo mặc định (C2). E2E P4 đã chạy lại trên cả ba tập.
3. Thống nhất **21,1%**, đếm 27 thay vì 31, bỏ nhãn "Zero-Oracle".
4. Không trích 33 và 12 ca "đã xóa" trong nhóm thư viện ẩn như thành công: 24 trong 45 ca dựa vào R4.
5. Sửa F-08 trong Studio.

### H.2 Trước khi bảo vệ

6. ✅ `scan-image` và Studio đã tìm mọi CVE của thư viện (nửa đầu của C3). Còn lại: không ghi phiên bản đoán như thật (F-07).
7. ✅ Đã đọc mọi commit vá (C4). Còn lại: không thất bại im lặng (C5).
8. Đo end-to-end không cho biết trước CVE, dù chỉ 30-50 JAR (C7).
9. Đóng băng lại, rồi mới dùng 38 CVE dự trữ **một lần**. Chỉ có 6 nhóm thư viện nên đây là bằng chứng yếu.

### H.3 Để có một bài báo

10. Tập kiểm thử mới: ít nhất 60 ca có lỗi được trả lời, nhãn độc lập, hai người gán.
11. So với Jaralyzer và Unshade bản tác giả, cùng đầu vào.
12. Nghiên cứu loại bỏ từng phần: khoảng phiên bản, quy tắc từ chối, VEX theo JAR.
13. C6, kèm số liệu về tác động của chuẩn hóa lên kiểm tra bản vá.

### H.4 Tùy chọn

Chọn method liên quan bảo mật; reachability; ngôn ngữ JVM khác; mở rộng DB; hỗ trợ obfuscation.

---

## I. Bản thay thế cho "Stage 2: Solution"

> Đề xuất thay mục 3 của `RND_GUIDE_THESIS.md`. Tôi **chưa** sửa file đó. ✅ đã có, 🔧 có nhưng cần sửa, 🆕 đề xuất.

### Nguyên tắc thiết kế

1. "An toàn" sai tệ hơn "cần xem".
2. Đoán không bao giờ trở thành biết khi đi sang bước sau.
3. Không đọc được khác với không có.
4. Mọi kết luận gắn với một JAR cụ thể, không gắn với tên thư viện.

### Đầu vào và đầu ra

- **Đầu vào:** JAR, WAR hoặc image; tùy chọn SBOM và danh sách cảnh báo.
- **Đầu ra:** với mỗi (JAR, bản sao, CVE): `affected`, `fixed`, `not_affected` hoặc `under_investigation`, kèm lý do và dấu vết. Kèm một dòng cho **mỗi** JAR không phân tích được.

### Các bước

| Bước | Yêu cầu | Baseline | Trạng thái |
|---|---|---|---|
| 1. Đọc và chuẩn hóa | Cùng nguồn khác JDK phải khớp; thay đổi bảo mật phải còn; báo phần không đọc được | Mã băm thô, jNorm | 🔧 F-02, F-09 |
| 2. Nhận dạng thư viện | Chịu được đổi package và bớt lớp; nói rõ khi không nhận ra | Unshade, CENTRIS-style | ✅ nhận dạng; 🆕 báo "không nhận ra" |
| 3. Xác định phiên bản | Trả khoảng khi không chắc; tách khai báo và suy ra | Chọn phiên bản tốt nhất | 🆕 |
| 4. Tìm CVE | Mọi CVE chạm vào khoảng | Theo một phiên bản; mọi CVE của thư viện | 🆕 |
| 5. Dựng chữ ký | Cặp JAR cùng nhánh; **mọi** commit; không lưu lỗi tạm thời | Jaralyzer | ✅ nhánh; 🔧 F-05, F-12 |
| 6. Phán quyết | Theo bảng dưới | Khoảng phiên bản, jNorm, Jaralyzer | 🔧 F-03, F-04 |
| 7. Xuất | VEX theo từng JAR; kiểm tra mâu thuẫn trước khi xuất | SBOM không VEX | 🔧 F-01 |

### Quy tắc quyết định

| Bằng chứng | Kết luận | Trạng thái |
|---|---|---|
| Bất kỳ bản sao nào có method khớp bản lỗi, và không khớp bản vá | `affected` | ✅ |
| Mọi method của chữ ký có mặt đều khớp bản vá, không có bằng chứng ngược, chữ ký đủ commit | `fixed` | 🔧 |
| Không thấy lớp, đọc đủ JAR, phiên bản **xác nhận**, bản chính thức có lớp | `under_investigation`, ghi "không thấy mã lỗi"; người duyệt có thể đổi thành `not_affected` | 🔧 |
| Bằng chứng hỗn hợp, thiếu, khác nhánh, lỗi tái xuất hiện | `under_investigation` + lý do | ✅ một phần |
| Không đọc được, không nhận ra, không có chữ ký, tải hỏng | `under_investigation` + lý do | 🆕 |

### Giả định

Có commit vá công khai; hai bản phát hành cùng nhánh có trên Maven Central; bản vá sửa thân method Java; tên lớp và method không bị đổi.

### Giới hạn cần viết thẳng

Độ phủ chữ ký 21,1% CVE ngẫu nhiên. Không đánh giá khả năng khai thác. Không xử lý obfuscation đổi tên lớp. Bản vá viết lại theo cách khác sẽ vào "cần xem".

### Số đo

An toàn sai trên **mọi** ca có lỗi và trên ca được trả lời; recall CVE ứng viên, tách theo DB có hoặc thiếu bản thật; độ phủ quyết định; recall từ đầu đến cuối; số ca cần xem mỗi JAR.

### Điều kiện nghiệm thu

| Cổng | Điều kiện | Hiện tại |
|---|---|---|
| G3.1 | 0 an toàn sai trên các fixture của kiểm định này | ✅ 0; trước khi sửa là 12 |
| G3.2 | VEX không làm mất cảnh báo của JAR `affected`, mọi thứ tự quét | ✅ trên 5 tình huống đã thử |
| G3.3 | Recall CVE ≥ 85% khi DB thiếu bản thật, trên mẫu mới | ✅ 88,4% [81,2-94,6] ở `scan-image`; trước khi sửa là 42,1%. Quy tắc cuối được chọn sau khi thấy mẫu này; cận dưới của khoảng tin cậy còn dưới 85% |
| G3.4 | Mỗi JAR đầu vào có một dòng kết quả | ❌ |
| G3.5 | Siết quy tắc làm mất không quá 10% kết luận an toàn đúng | ⚠️ đạt trên phát triển (7,3%); **không đạt** trên Red Hat (14,3%, tức 3 trong 21 ca) và 79 JAR E2E (37,5%) |

---

## J. Trả lời 16 câu hỏi

| # | Câu hỏi | Trả lời |
|---|---|---|
| 1 | Nhận ra thư viện ẩn không có metadata? | **Có**, nếu thư viện có trong DB: 347/374 JAR. Chưa hơn CENTRIS-style |
| 2 | Nhận ra thư viện có phiên bản thật ngoài DB? | **Thư viện: thường có** (144/164). **Phiên bản: không**, và không báo là mình không biết |
| 3 | Tìm CVE khi không có phiên bản chính xác? | **Kém.** 31,2% khi DB thiếu bản thật |
| 4 | Kiểm tra CVE đã biết khi không có phiên bản? | **Phần lớn có.** Kết quả gần như không đổi trên 212 ca, nhưng có 1 ca an toàn sai do R4 |
| 5 | Xử lý danh tính mơ hồ? | **Một phần.** Đồng hạng thì giữ hết. Gần giống thì không |
| 6 | Chứa một phần mà không kết luận nguy hiểm? | **Chưa.** F-02, F-03 |
| 7 | Phân biệt backport với bản có lỗi? | **Có, trong phạm vi hẹp.** 17/28 đúng, 4 báo động sai, 0 an toàn sai trên 57 ca có lỗi đã rà nhãn |
| 8 | Vá theo cách khác hoặc vá thiếu? | **Cách khác: từ chối, đúng.** **Vá thiếu: có thể báo an toàn sai** (F-04, F-05) |
| 9 | Từ chối an toàn? | **Ở bước phán quyết thì khá tốt; ở các bước trước thì không** |
| 10 | SBOM/VEX đáng tin? | **SBOM hợp lệ**, nhưng ghi phiên bản đoán như thật. **VEX: chưa**, không nên phát hành trước khi sửa F-01 |
| 11 | Kiểm tra bytecode có cải thiện scanner end-to-end? | **Chưa chứng minh.** Có dấu hiệu tốt: 24 và 27 phát hiện thêm, 17 backport được xóa đúng. Đánh giá E2E hiện tại không trả lời được |
| 12 | Bao nhiêu phần câu hỏi nghiên cứu được chứng minh? | Một tỷ lệ phần trăm sẽ gây hiểu lầm. **Vế "xác định trạng thái bản vá": được hỗ trợ khá.** **Vế "khi danh tính và phiên bản không khôi phục được": chưa được hỗ trợ**, và đó là vế làm câu hỏi này khác các công trình trước |
| 13 | Vấn đề chưa giải quyết quan trọng nhất? | Độ không chắc chắn của phiên bản bị mất ngay sau bước nhận dạng. Nó gây ra cả F-03, F-06 và F-07 |
| 14 | Ba cải tiến đầu tiên? | **(1) C1**: tool đang giấu cảnh báo thật. **(2) C2**: sửa nhỏ, gần như không mất gì. **(3) C3**: trả lời đúng câu hỏi nghiên cứu |
| 15 | Đủ cho đồ án tốt nghiệp chưa? | **Đủ về khối lượng và độ sâu**, với hai điều kiện: sửa xong mục H.1, và thu hẹp tuyên bố thành "kiểm tra bản vá ưu tiên an toàn khi đã biết thư viện và CVE". Muốn giữ nguyên câu hỏi nghiên cứu thì phải làm thêm H.2 |
| 16 | Cần thêm gì để công bố tốt? | Cài C3 và so với cách đơn giản nhất; tập kiểm thử mới, độc lập, ≥ 60 ca có lỗi được trả lời; E2E không biết trước CVE; so với Jaralyzer và Unshade bản tác giả; kết quả theo từng thư viện |

---

## Phụ lục: chạy lại

```bash
bash pilot/audit_pipeline_correctness/setup.sh
```

Script tạo vùng làm việc riêng ở `/tmp/sbom_audit`, lấy đúng code của `3b8089b`, và in ra thứ tự chạy. Kết quả đã lưu ở `pilot/audit_pipeline_correctness/results/`.
