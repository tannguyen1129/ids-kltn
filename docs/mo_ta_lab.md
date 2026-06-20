# Mô tả Lab thực nghiệm: Cách dựng và cách vận hành

Tài liệu này diễn giải chi tiết cách xây dựng (dựng lab) và cách hoạt động (vận hành) của môi trường thực nghiệm trong khóa luận — một hệ thống IDS/IDPS tích hợp AI (XGBoost) với cơ chế phản ứng tự động bằng Ansible.

---

## 1. Tổng quan & triết lý thiết kế

Lab không chỉ là nơi tạo dữ liệu mạng để phát hiện tấn công, mà phải kiểm chứng được **toàn bộ chuỗi vận hành đầu-cuối**: sinh lưu lượng kiểm thử → thu thập PCAP → trích xuất đặc trưng → suy luận bằng mô hình AI → hiển thị trên dashboard → áp ngưỡng quyết định → kích hoạt playbook phản ứng.

Điểm khác biệt so với cách "xử lý file ngoại tuyến tách rời": lab được triển khai trên **hạ tầng Cloud theo mô hình 3 máy**, tách biệt rõ ba vai trò (sinh lưu lượng / máy đích / điều phối trung tâm). Nhờ vậy hệ thống được đánh giá không chỉ ở chất lượng mô hình, mà còn ở khả năng phối hợp giữa pipeline dữ liệu, dashboard giám sát và cơ chế phản ứng.

Một nguyên tắc cốt lõi: **đầu ra mô hình không được dùng tuyệt đối để phản ứng ngay**, mà đi qua một tầng điều phối phân ngưỡng (không hành động / cảnh báo / cần rà soát / phản ứng tự động) nhằm giảm rủi ro chặn nhầm khi độ tin cậy chưa đủ cao.

---

## 2. Cách dựng Lab

### 2.1. Kiến trúc 4 lớp

Hệ thống được tổ chức theo 4 lớp:

1. **Lớp hạ tầng thực nghiệm** — 3 máy (`ai-ansible`, `target-01`, `kali-01`) cùng kho PCAP đầu vào, mô hình suy luận, playbook Ansible, dashboard và nhật ký.
2. **Lớp dữ liệu và tiền xử lý** — nhận PCAP, chia nhỏ file nếu cần, trích xuất đặc trưng, tạo dữ liệu bảng đầu vào.
3. **Lớp phân tích và phát hiện** — chứa mô hình AI đã huấn luyện, suy luận để xác định lưu lượng bình thường/tấn công và loại tấn công.
4. **Lớp điều phối và phản ứng** — ánh xạ kết quả nhận diện sang playbook phù hợp và thực thi qua Ansible.

Mô hình nhiều lớp này phản ánh đúng bản chất IDPS hiện đại: lớp giám sát/phân tích được tách khỏi lớp thực thi hành động.

### 2.2. Ba máy trong môi trường thực nghiệm

| Máy / nút | vCPU | RAM | Disk | Vai trò chính |
|---|---|---|---|---|
| **ai-ansible** | 8 | 8 GB | 60 GB | Nút trung tâm: API + dashboard, worker xử lý PCAP, pipeline suy luận, DB kết quả, engine phân ngưỡng, **Ansible control node** |
| **target-01** | 2 | 8 GB | 60 GB | Máy đích cần bảo vệ: chạy dịch vụ mục tiêu, bắt gói tạo PCAP, chịu tác động của playbook phản ứng |
| **kali-01** | 2 | 8 GB | 60 GB | Máy sinh lưu lượng kiểm thử: quét cổng, dò dịch vụ, brute force, HTTP bất thường, DDoS… |

**ai-ansible** — "bộ não" của hệ thống. Lưu trữ mô hình XGBoost đã huấn luyện, bộ tiền xử lý (scaler), các playbook, cơ sở dữ liệu kết quả; vận hành API, dashboard, worker, engine ngưỡng và đóng vai trò Ansible control node.

**target-01** — tài sản cần bảo vệ. Chạy các dịch vụ mục tiêu (SSH, Nginx, UFW, rsyslog), nhận lưu lượng từ kali-01, là điểm bắt gói chính tạo PCAP, và là nơi thực thi hành động phản ứng (chặn IP, cô lập dịch vụ…).

**kali-01** — nguồn sinh lưu lượng tấn công có kiểm soát, chỉ dùng cho mục đích kiểm thử.

### 2.3. Nguyên tắc kết nối mạng

- **Public IP**: phục vụ quản trị từ ngoài (SSH, deploy mã nguồn, giám sát từ máy cá nhân).
- **Private IP**: giao tiếp nội bộ giữa các máy, để tách biệt môi trường thực nghiệm và mô phỏng gần với mạng doanh nghiệp nội bộ.

Việc phân tách này tách rõ **kênh quản trị** khỏi **kênh xử lý lưu lượng thực nghiệm** — quan trọng để lưu lượng SSH quản trị không bị nhầm thành tấn công. Ansible chạy theo mô hình **agentless** (qua SSH + playbook YAML), không cần cài agent trên target.

### 2.4. Tổ chức mã nguồn

Kho mã nguồn phân tầng theo chức năng:

- `ansible/` — cấu hình điều phối, danh sách nút (inventory), ánh xạ playbook và các playbook phản ứng.
- `app/` — mô-đun API, cơ sở dữ liệu, xử lý hành động, theo dõi chỉ số, engine ngưỡng, giao diện dashboard.
- `pipeline/` — trích xuất đặc trưng từ PCAP, chuẩn hóa dữ liệu, suy luận mô hình.
- Các thư mục phụ trợ: dữ liệu, mô hình, log, tài liệu kỹ thuật.

### 2.5. Các dịch vụ nền

| Dịch vụ | Vai trò | Chức năng |
|---|---|---|
| API service | Cổng điều khiển trung tâm | Giao diện web + API để tải PCAP, xem dashboard, kích hoạt hành động |
| PCAP worker | Xử lý nền | Nhận PCAP, gọi pipeline trích đặc trưng + suy luận, ghi kết quả |
| Syslog receiver | Thu nhận sự kiện | Ghi sự kiện syslog phục vụ quan sát và kịch bản live event |
| PCAP pull service | Đồng bộ dữ liệu | Chuyển/đồng bộ PCAP về máy trung tâm để xử lý ngoại tuyến |
| Target capture service | Thu bắt lưu lượng trên target | Tạo đầu vào cho các phiên thực nghiệm và đối chiếu kết quả |

---

## 3. Lớp dữ liệu: từ PCAP đến đặc trưng

### 3.1. Tổ chức dữ liệu đầu vào

PCAP được tổ chức theo quy ước thư mục:

```
./pcaps/<ATTACK_TYPE>/*.pcap
```

Tên thư mục cha `<ATTACK_TYPE>` chính là **nhãn đa lớp** (`label`). Từ đó hệ thống tự suy ra hai nhãn:

- `label` — loại tấn công / loại lưu lượng (lấy từ thư mục cha).
- `is_attack` — nhãn nhị phân: `0` cho Benign/Normal, `1` cho mọi loại tấn công.

Trong giai đoạn suy luận, nhãn này **không** được dùng để dự đoán — chỉ dùng để đối chiếu kết quả (nhãn kỳ vọng vs nhãn dự đoán vs playbook kích hoạt).

### 3.2. Quy trình chuyển PCAP → CSV

Mỗi mẫu đầu ra tương ứng một **cửa sổ 10 gói tin liên tiếp** (cân bằng giữa giữ ngữ nghĩa lưu lượng và tổ chức dữ liệu hàng–cột). Các bước:

1. Nạp tệp PCAP theo quy ước thư mục.
2. Suy diễn nhãn (`label`, `is_attack`) từ đường dẫn.
3. Tách tệp nếu cần — với PCAP lớn, dùng `tcpdump -C` chia nhỏ theo kích thước.
4. Trích xuất đặc trưng — mỗi cửa sổ 10 gói → một dòng dữ liệu.
5. Gộp các CSV trung gian thành một CSV thống nhất cho mỗi PCAP.
6. Lưu dữ liệu phục vụ tiền xử lý / huấn luyện / suy luận.

**Hai chế độ xử lý:**

- **split** — chia PCAP bằng `tcpdump -C`, xử lý song song nhiều tiến trình → ưu tiên tốc độ và khả năng mở rộng.
- **non-split** — xử lý trực tiếp toàn bộ tệp → ưu tiên bảo toàn ngữ cảnh đặc trưng.

**Đánh đổi quan trọng:** đặc trưng ngữ cảnh ngắn hạn (1 giây / 5 giây) bị *reset* theo từng tệp con khi split, làm giảm tính liên tục của tín hiệu hành vi. Vì vậy hệ thống hỗ trợ linh hoạt cả hai chế độ.

**Tham số mặc định pipeline:** cửa sổ 10 gói · kích thước tệp con 10 MB · 8 tiến trình song song. Hệ thống luôn làm sạch thư mục tạm trước mỗi PCAP mới để tránh lẫn dữ liệu; nếu split lỗi hoặc trích xuất thất bại thì dừng và ghi cảnh báo thay vì tạo dữ liệu sai âm thầm.

### 3.3. Bộ đặc trưng (các nhóm chính)

- **Siêu dữ liệu**: `flow_id`, timestamp, IP/port nguồn–đích, tên PCAP (phục vụ truy vết; có thể loại khi huấn luyện để tránh rò rỉ).
- **Thống kê luồng cơ bản**: số gói, tổng byte, thời lượng, packet/s, byte/s.
- **Độ dài gói**: min/max/mean/std/median, percentile (p10–p99), IQR; tách theo hướng forward/backward — hữu ích phân biệt flood, scan, lưu lượng app.
- **Thời gian & khoảng cách gói**: inter-arrival time (IAT), active/idle — phản ánh nhịp và mức burst (brute force, recon, DoS).
- **Tín hiệu IP/TCP**: TTL, cờ TCP (SYN/FIN/RST…), trạng thái bắt tay, RTT SYN↔SYN-ACK, retransmission, duplicate ACK, out-of-order, zero-window.
- **Dấu hiệu ứng dụng/giao thức**: marker nhị phân TCP/UDP/ICMP/ARP/HTTP/HTTPS/DNS/SSH/FTP/MQTT/CoAP…
- **HTTP**: số request, tỷ lệ GET/POST, độ dài URI/query, mã trạng thái 2xx–5xx, tín hiệu nghi SQLi / path traversal.
- **DNS**: số query/response, số tên miền khác nhau, NXDOMAIN, entropy qname.
- **TLS (lightweight)**: số record, handshake, ClientHello/ServerHello, byte application data (không giải mã).
- **ARP**: số gói, tỷ lệ phản hồi, gratuitous ARP, IP↔nhiều MAC (phát hiện spoofing).
- **Ngữ cảnh 1s/5s**: bộ đếm theo 2 cửa sổ thời gian ngắn (số kết nối, số nguồn duy nhất, SYN, HTTP request, tỷ lệ thất bại bắt tay) — giúp nhận diện flood/recon/brute force.

---

## 4. Cách Lab vận hành: luồng đầu-cuối 7 giai đoạn

Hệ thống nhận đầu vào theo **2 chế độ**: (a) upload PCAP thủ công (ngoại tuyến) và (b) **live traffic** — PCAP sinh liên tục từ target khi kali-01 tấn công. Dù chế độ nào, luồng xử lý đều thống nhất qua 7 giai đoạn, mọi trạng thái phiên được lưu vết trong DB.

**Giai đoạn 1 — Tiếp nhận đầu vào.** Mỗi PCAP kèm sidecar metadata: định danh phiên, kịch bản, cặp IP nguồn–đích kỳ vọng và (với thực nghiệm có kiểm soát) nhãn kỳ vọng + mức quyết định kỳ vọng. Phiên khởi tạo trạng thái `processing`.

**Giai đoạn 2 — Feature extraction.** Chuyển raw PCAP sang bảng cấp *flow window*: mỗi dòng = một cửa sổ gồm 24 đặc trưng đầu vào + các trường định danh (IP, port, flow_id). PCAP lớn được tách chunk xử lý song song.

**Giai đoạn 3 — Lọc endpoint & bảo vệ live.** Chỉ giữ luồng giữa cặp IP đã khai báo; loại trừ lưu lượng SSH quản trị giữa control node và target (để không bị quy là tấn công). Với capture trực tiếp, một **no-signal guard** kiểm tra số dòng có nguồn thuộc danh sách kẻ tấn công đã cấu hình — nếu không vượt ngưỡng tối thiểu, phiên được đánh dấu `no_signal` và bỏ qua suy luận để giảm báo nhầm do nhiễu nền.

**Giai đoạn 4 — Binary inference.** Mô hình nhị phân áp scaler đã lưu từ huấn luyện, dự đoán xác suất tấn công `p_i` cho từng cửa sổ. Vì mỗi PCAP có nhiều cửa sổ nhưng quyết định ở cấp PCAP, áp dụng **Multiple Instance Learning (MIL)**: PCAP = *bag*, cửa sổ = *instance*. Điểm bag tổng hợp qua 3 pooling theo cấu trúc OR:

- **mean pooling**: trung bình xác suất ≥ τ_mean (= 0.5)
- **instance-level voting**: tỷ lệ cửa sổ vượt ngưỡng ≥ τ_ratio (= 0.30)
- **max pooling**: max xác suất ≥ τ_top (= 0.95)

Bag bị gán "tấn công" nếu **bất kỳ** điều kiện nào thỏa. Thiết kế này cân bằng giữa tấn công cường độ cao đồng đều và tấn công thưa thớt có cửa sổ đỉnh điểm rõ rệt.

**Giai đoạn 5 — Multiclass inference & label trust check.** Mô hình đa lớp chạy trên tối đa K cửa sổ có xác suất cao nhất. Gom nhãn bằng **majority vote** (lấy argmax mỗi cửa sổ, đếm tần suất); tỷ lệ phiếu của lớp top-1 là *multiclass confidence* `m_c`, biên top1–top2 là `m_m`. Nhãn chỉ đáng tin khi cả `m_c` và `m_m` vượt ngưỡng đã hiệu chuẩn; nếu không, gán `needs_review`. Ngưỡng tin cậy theo lớp `T_vote[ℓ]` hiệu chuẩn trên validation theo one-vs-rest, chọn operating point tối ưu F1.

**Giai đoạn 6 — Phân tầng quyết định.** Engine ngưỡng ánh xạ bộ tín hiệu `(y_b, c_b, ℓ, m_c, m_m, w)` (với `c_b` = binary confidence, `w` = trạng thái whitelist) thành mức quyết định + playbook. Với T3 có thêm điều kiện `m_c ≥ T^(T3)[ℓ]` — ngưỡng auto-response hiệu chuẩn theo precision ≥ 0.95. Hai lớp bảo vệ (label trust + T3 floor) cùng tồn tại để hạn chế chặn nhầm ở chế độ tự động.

**Giai đoạn 7 — Hành động & lưu vết.** Khi mức quyết định yêu cầu can thiệp, hệ thống gọi playbook tương ứng (chặn IP, cô lập dịch vụ, kiểm soát web attack…) trên target-01. Mọi trạng thái trung gian (giai đoạn xử lý, lý do quyết định, các đại lượng tin cậy, metadata cửa sổ điểm cao nhất) được ghi đầy đủ phục vụ hậu kiểm.

---

## 5. Tầng phản ứng tự động bằng Ansible

### 5.1. Vai trò

Ansible **không** tham gia huấn luyện, chỉ hoạt động ở pha **sau nhận diện**: biến nhãn tấn công thành hành động kỹ thuật cụ thể — chặn IP nguồn trên firewall, vô hiệu hóa tạm thời dịch vụ/cổng, cô lập máy khỏi phân đoạn mạng, tăng mức ghi log/thu thập điều tra, khôi phục chính sách sau thời gian làm mát.

### 5.2. Bảng phân tầng ngưỡng quyết định

| Ngưỡng | Mức rủi ro | Quyết định | Ý nghĩa vận hành |
|---|---|---|---|
| **T0** | Thấp | `no_action` | Lành tính hoặc khớp whitelist IP; không kích hoạt playbook |
| **T1** | Trung bình | `alert_only` | Có dấu hiệu nhưng `c_b < 0.70` hoặc nhãn `needs_review`; chỉ cảnh báo / rà soát thủ công |
| **T2** | Cao | `controlled_response` | Nhãn đáng tin nhóm `recon`/`brute_force`/`web_attack`/`dns`; chạy playbook **có bước review** trước khi thực thi |
| **T3** | Rất cao | `auto_response` | Nhãn nhóm `dos`/`ddos`/`malware`/`lateral` và `m_c ≥ T^(T3)[ℓ]`; **tự động** chạy playbook can thiệp |

### 5.3. Ánh xạ loại tấn công → phản ứng

| Nhóm tấn công | Phản ứng chính | Playbook tiêu biểu |
|---|---|---|
| Recon / Scan | Chặn tạm IP nguồn, tăng log | `block_ip.yml` |
| Brute Force | Chặn IP, giới hạn truy cập dịch vụ | `block_ip.yml` |
| DoS / DDoS | Chặn / giới hạn tốc độ, bảo vệ dịch vụ trọng yếu | `isolate_service.yml` |
| Web Attack | Chặn IP / URI bất thường, tăng log web | `contain_web_attack.yml` |
| Malware / C2 | Cô lập nguồn, hạn chế kết nối ra ngoài | `mitigate_malware_c2.yml` |
| Spoofing / ARP | Cô lập nút nghi ngờ, làm mới luật mạng | — |

### 5.4. Cơ chế an toàn

Vì mọi mô hình phân loại đều có xác suất sai, lab không kích hoạt phản ứng vô điều kiện. Năm cơ chế bảo vệ:

1. **Ngưỡng kích hoạt** — chỉ thực thi khi độ tin cậy vượt ngưỡng.
2. **Danh sách trắng (whitelist)** — không phản ứng tự động với máy/IP được bảo vệ đặc biệt.
3. **Thời gian làm mát (cooldown)** — tránh lặp lại cùng phản ứng trong thời gian ngắn.
4. **Ghi nhật ký đầy đủ** — lưu mọi quyết định kích hoạt phục vụ hậu kiểm.
5. **Khả năng hoàn tác (rollback)** — playbook khôi phục đưa hệ thống về trạng thái trước phản ứng.

### 5.5. Schema nhật ký tối thiểu

Mỗi bản ghi gồm: `event_time`, `data_source`, `pred_is_attack`, `pred_label`, `confidence`, `decision` (+ lý do), `playbook_id`, `action_result`, `affected_asset`.

---

## 6. Kết quả vận hành thực nghiệm

### 6.1. Độ trễ xử lý (53 phiên đầu, trạng thái `completed`)

- **Độ trễ phát hiện trung bình ≈ 11.48 giây** (từ khi worker nhận PCAP đến khi ghi nhận quyết định ngưỡng).
- Phân rã: feature extraction ≈ **8.0 giây**, inference ≈ **3.06 giây**.
- Feature extraction tỉ lệ thuận với kích thước PCAP (duyệt từng gói); inference gần như hằng số (bảng có chiều cố định).
- Phân tán cao: feature p50 = 1.91s, p95 = 49.19s, p99 = 58.19s. Phiên chậm nhất 63.15s (DDoS-ICMP_Flood, ~58.000 gói); phần lớn Recon/benign hoàn tất < 5s.

**Độ trễ theo họ tấn công:** inference ổn định ~3.3–3.5s (5/6 họ); feature extraction chênh tới 20× giữa Recon (<1s) và DDoS (~10s).

### 6.2. Độ trễ & kết quả theo tầng quyết định

| Tầng | N | Feature (s) | Detection (s) | Kết quả hành động |
|---|---|---|---|---|
| T0 | 5 | 0.80 | 1.46 | Không cần hành động |
| T1 | 16 | 5.31 | 9.13 | 6 success / 1 failed (9 không gọi playbook) |
| T2 | 6 | 8.91 | 13.94 | 6/6 = 100% success |
| T3 | 26 | 10.83 | 14.21 | 16/26 success (10 chưa lưu kết quả) |

### 6.3. Độ tin cậy vận hành

- **Tỷ lệ thực thi playbook thành công ≈ 96.5%** (28 success / 1 failed, loại trừ phiên chưa lưu).
- **T2 và T3 đạt 100% success** trên các phiên đã ghi nhận — quan trọng vì T3 tác động lớn nhất tới target.
- Trong 53 phiên, journal **không có WARN/ERROR/Exception**, 0 phiên `failed`.
- Cơ chế bảo vệ hoạt động đúng: ví dụ phiên `DDoS-SlowLoris` chỉ có 1 cửa sổ tấn công bị giữ ở T1 (`alert_only`) thay vì cố auto-response trên dữ liệu quá thưa.

### 6.4. Mức độ đóng vòng điều hành (closed-loop)

- T0 = đóng vòng phủ định (không can thiệp); T1 = mở vòng (human-in-the-loop); T2 = đóng vòng có giám sát; T3 = đóng vòng tự động.
- Tỷ lệ đóng vòng tự động hoàn chỉnh: 22/53 = **41.5%**; cộng T0 → "không cần can thiệp con người sau quyết định" = 27/53 = **50.9%**.
- Phân hóa playbook theo họ tấn công đúng nguyên tắc *risk-based response*: DDoS/DoS → `isolate_service`; Recon → `block_ip`; Web attack → `contain_web_attack` (giữ review thủ công dù confidence cao); Malware → `mitigate_malware_c2`.

---

## 7. Rủi ro & giới hạn của thiết kế

1. **Chênh lệch dữ liệu huấn luyện vs thực nghiệm** — lưu lượng thực trong môi trường 3 máy có thể khác CICIoT2023 về nhịp độ, nhiễu, cấu trúc phiên, phân bố lớp → có thể giảm hiệu năng.
2. **Cảnh báo giả / phản ứng sai** — nếu đầu ra mô hình không được kiểm soát tốt bằng ngưỡng; giảm thiểu bằng ngưỡng, review, whitelist, log, rollback.
3. **Độ trễ xử lý** — tăng khi xử lý liên tục nhiều PCAP hoặc phiên lớn (DDoS >50.000 gói có thể lên ~63s, vượt yêu cầu phản ứng <10s nếu mở rộng sản xuất).
4. **Chất lượng PCAP phụ thuộc vị trí bắt gói** — split có thể làm mất ngữ cảnh quan trọng.
5. **Phạm vi tấn công đã biết** — chưa giải quyết zero-day, chưa mở rộng quy mô sản xuất nhiều điểm giám sát.

---

## 8. Tóm tắt

Lab là môi trường 3 máy trên Cloud (`ai-ansible` / `target-01` / `kali-01`) chứng minh được **vòng khép kín** từ sinh lưu lượng → bắt PCAP → trích đặc trưng (cửa sổ 10 gói, 24 đặc trưng) → suy luận AI hai tầng (binary MIL + multiclass majority vote) → phân ngưỡng quyết định 4 mức (T0–T3) → phản ứng tự động bằng Ansible — toàn bộ có truy vết đầy đủ, độ trễ phát hiện trung bình ~11.5s và tỷ lệ thực thi playbook ~96.5%.
