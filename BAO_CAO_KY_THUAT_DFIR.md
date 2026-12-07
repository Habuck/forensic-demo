# Báo cáo kỹ thuật — TechGlobal DFIR Demo  
## Bẫy FIM, Zero-Width Canary, Hash-Chain & Phát hiện exfiltration (Zeek/RITA)

**Mã vụ án:** DFIR-2026-TGC-0031  
**Kịch bản:** Insider đột nhập hệ thống — Trần Văn X (`tranvanx`) — Dell Latitude `192.168.1.105` — 03/10/2026  
**Engine chính:** `fim_quantum_trap.sh` | **Entry:** `./demo.sh`  
**Tang vật gốc:** `tailieumat.docx` (bọc thành `EV-001_TaiLieuMat_TechGlobal.docx`)

---

## 1. Tóm tắt điều hành

Demo mô phỏng một vụ **rò rỉ dữ liệu nội bộ** theo chuỗi: đăng nhập trái phép → đọc tài liệu mật → nén → upload cloud (~4,5 GB lên Google Drive). Trên sân khấu, phần **live** tập trung vào hành vi **phi tang** (xóa tên/IP trên trang bìa Word) — nhưng hệ thống vẫn chứng minh **đã lấy và đẩy dữ liệu ra ngoài** qua log mạng (EV-004) và tương quan timeline (EV-003).

Bốn lớp phòng thủ / phát hiện được trình diễn:

| Lớp | Cơ chế | Mục đích trong demo |
|-----|--------|---------------------|
| **FIM (File Integrity Monitoring)** | SHA-256 so với `MANIFEST.sha256` | Phát hiện mọi thay đổi byte trên tang vật |
| **Zero-Width Canary** | Thủy vân Unicode ẩn trong `word/document.xml` | Bắt thủ phạm dù đã xóa chữ nhìn thấy trên bìa |
| **Hamming / SAC** | So sánh bit-level hai digest SHA-256 | Minh họa “avalanche” — sửa nhỏ → hash đổi mạnh |
| **Hash-Chain log** | Chuỗi `L_k = SHA256(timestamp ‖ action ‖ PREV:L_{k-1})` | Nhật ký điều tra không sửa ngược được dễ dàng |
| **Network anomaly (Zeek/RITA model)** | Throughput, Shannon entropy, Beacon score từ EV-004 | Cảnh báo cloud exfiltration sau khi FIM kích hoạt |

---

## 2. Bối cảnh vụ án (timeline logic)

Đây là **đột nhập vào hệ thống** (không phải đập cửa vật lý):

```
20:15  Event 4624 — tranvanx đăng nhập ngoài giờ (192.168.1.105)
20:18  Event 4663 — đọc \\FS01\Confidential\tailieumat.docx  ← “lấy file”
20:44  Event 4688 — 7z.exe nén Data_Personal.zip
21:15  EV-004 — bắt đầu HTTPS upload → drive.google.com
23:15  ~4,5 GB outbound trong 2 giờ
23:31  Event 4634 — đăng xuất
```

**Demo live (Word + Cmd+S):** mô phỏng bước **sau khi đã copy/nén/upload** — kẻ xấu quay lại sửa bìa tài liệu để xóa dấu vết. Khi lưu file, engine tự chạy: FIM đỏ → giải mã canary → iMessage → banner upload Drive.

---

## 3. Kiến trúc thư mục & tang vật

```
forensic_demo/
├── demo.sh                          → exec fim_quantum_trap.sh
├── fim_quantum_trap.sh              → engine chính
├── tailieumat.docx                  → nguồn gốc (trước khi bọc)
├── imessage.local                   → TO=... (gitignore)
├── tools/
│   ├── docx_canary.py               → canary OOXML
│   └── imessage_send.applescript    → fallback gửi tin
└── HoSoPhapY_TranVanX_2026/
    ├── Active_Evidence/             → bản đang điều tra (ghi được)
    │   ├── EV-001_...docx
    │   ├── EV-002_Data_Personal.zip
    │   ├── EV-003_Windows_Security.log
    │   └── EV-004_Firewall_Outbound.log
    ├── Snapshot_Vault_RO/           → snapshot chmod 444 (read-only)
    ├── MANIFEST.sha256
    ├── Chain_of_Custody.txt
    ├── investigation.log            → hash-chain
    └── Network_Anomaly_Report.txt   → sau [7]
```

| Mã EV | Nội dung | Vai trò pháp y |
|-------|----------|----------------|
| **EV-001** | `.docx` có trang bìa TechGlobal + canary | Tang vật số bị can thiệp / phi tang |
| **EV-002** | Zip chứa EV-001 | Bằng chứng gói dữ liệu trước exfil |
| **EV-003** | Windows Security (4624, 4663, 4688, 4634) | Xác thực ai, khi nào, đọc/nén gì |
| **EV-004** | Firewall/Zeek-style outbound | Upload HTTPS ~4,5 GB → `drive.google.com` |

**Lab 1 (mô phỏng):** tạo `Dell_Latitude_192.168.1.105.img` (5 MB `dd`) — minh họa thu giữ bit-stream, không phải ảnh đĩa thật 500 GB.

---

## 4. Nguyên lý & kỹ thuật từng bẫy

### 4.1. FIM — Giám sát toàn vẹn SHA-256

**Nguyên lý:** Khi khởi tạo Lab 1–3, script tính `shasum -a 256` cho mọi `EV-*` trong `Active_Evidence` và ghi vào `MANIFEST.sha256`. Mỗi lần quét (`verify_engine_core`), hash hiện tại được so với dòng manifest tương ứng.

- **Khớp:** trạng thái `OK — D_bit=0`.
- **Lệch:** `ALERT: TAMPERED!` — kích hoạt phân tích Hamming (nếu là file manifest) và diff/canary (nếu là `.docx`).

**Auto-watch:** Vòng lặp poll mỗi 1 giây trên hash EV-001; khi Word **Cmd+S** làm đổi nội dung OOXML, hash đổi → `fire_full_intrusion_response()` không cần bấm thêm phím menu.

**FIM Daemon ([4]):** Cùng logic quét, lặp vô hạn mỗi ~1,5 s; lần đầu phát hiện tamper ghi hash-chain + iMessage + cảnh báo Drive compact.

**Snapshot (Lab 2):** Copy toàn bộ `Active_Evidence` → `Snapshot_Vault_RO`, `chmod 444`. Bản snapshot dùng để **diff trang bìa** và **rollback** ([6]) — khôi phục tang vật gốc cho lần demo tiếp theo.

---

### 4.2. Zero-Width Canary — Bẫy trong OOXML

**File triển khai:** `tools/docx_canary.py`

**Ý tưởng:** Microsoft Word lưu `.docx` dạng ZIP; nội dung chính nằm ở `word/document.xml`. Attacker thường sửa **văn bản nhìn thấy** trên bìa; họ hiếm khi biết có **chuỗi Unicode zero-width** gắn với dòng đánh dấu `TECHGLOBAL_COVER`.

**Mã hóa bit:**

- Bit `0` → U+200B (ZERO WIDTH SPACE)
- Bit `1` → U+200C (ZERO WIDTH NON-JOINER)

Chuỗi tag ASCII (mặc định):

```text
CANARY_ID:tranvanx|IP:192.168.1.105|TIME:2026-10-03_20:30
```

Mỗi byte tag → 8 bit → 8 ký tự ZW; chèn vào run XML ngay sau dòng marker `TECHGLOBAL_COVER` trên trang bìa.

**Giải mã:** Quét byte UTF-8 trong XML tìm sequence `E2 80 8B` (0) và `E2 80 8C` (1), ghép bit → ASCII in được.

**Tamper / Word thật:** Khi user xóa `tranvanx` và `192.168.1.105` trên bìa, Word chỉ sửa các node `<w:t>` chứa text hiển thị; run chỉ chứa ZW **không bị đụng** (logic `repl_t` trong `cmd_tamper` bảo vệ run pure-ZW). Kết quả: **mắt thường sạch**, **canary vẫn decode được**.

**Lệnh CLI hỗ trợ:**

```bash
python3 tools/docx_canary.py wrap --src tailieumat.docx --dst ... --tag "CANARY_ID:..."
python3 tools/docx_canary.py decode HoSoPhapY_.../Active_Evidence/EV-001_....docx
python3 tools/docx_canary.py cover <path>    # in trang bìa (đã strip ZW)
python3 tools/docx_canary.py tamper <path>   # xóa token hiển thị, giữ canary
```

---

### 4.3. Hamming bit-level & SAC (Strict Avalanche Criterion)

**Nguyên lý giảng dạy:** SHA-256 là hàm băm mật mã — thay đổi nhỏ đầu vào → ~50% bit đầu ra đảo (SAC). Demo không “bẻ” SHA-256; nó **đo** khoảng cách Hamming giữa hai digest hex 64 ký tự (256 bit).

**Cách tính trong script:**

- Với từng cặp nibble hex của `H₀` (manifest) và `Hₜ` (file hiện tại): XOR → popcount bit → cộng thành `D_bit`.
- `D_hex`: số vị trí ký tự hex khác nhau (max 64).
- In phần trăm so với 256 bit: thường quanh **~47–50%** khi sửa vài dòng bìa — minh họa avalanche.

**Rollback:** Sau khi copy snapshot về `Active_Evidence`, hash khớp lại → `D_bit = 0`.

---

### 4.4. Hash-Chain — Nhật ký điều tra

**Công thức:**

```text
raw_entry = "<timestamp> | <action> | PREV:<L_{k-1}>"
L_k = SHA256(raw_entry)
```

Dòng ghi file: `raw_entry | L_k`

**Verify:** Script đọc từng dòng `investigation.log`, kiểm tra `PREV` khớp hash dòng trước và `L_k` = `SHA256(raw_entry)`. Nếu ai sửa/xóa dòng giữa chuỗi → `L_k BROKEN`.

**Lưu ý triển khai:** Chuỗi `action` không được chứa ` | ` (delimiter); script tự thay bằng `;`.

**Sự kiện typcial trong log:** `LAB1_DISK_IMAGE`, `LAB2_SNAPSHOT`, `LAB3_MANIFEST`, `FIM_DAEMON_ALERT`, `IMESSAGE_ALERT`, `NET_ANOMALY_DETECTED`, `UPLOAD_DRIVE_DETECTED`, `TRAP_DEMO`, `SNAPSHOT_ROLLBACK`, v.v.

---

### 4.5. Phát hiện mạng (mô hình Zeek / RITA)

**Nguồn:** `EV-004_Firewall_Outbound.log` (dòng Zeek-style với `bytes_out`, `pkts_out`, `duration`, `SNI`, `file`, `method`).

**Chỉ số demo:**

| Chỉ số | Ý nghĩa | Trong kịch bản |
|--------|---------|----------------|
| **Throughput** | `bytes / duration` so baseline ~150 KB/s | Upload đêm → hệ số >> 1 |
| **Shannon entropy H** | Độ ngẫu nhiên payload (bits/byte) | Zip/TLS ~ gần 8 → “file nén/mã hóa” |
| **Beacon score** | `0.3·Dur + 0.4·Vol + 0.2·Pkt + 0.1·ToD` | Kết nối dài + ~4,5 GB + ngoài giờ → ~1.0 |

Menu **[7]** chạy phân tích đầy đủ + biểu đồ ASCII + ghi `Network_Anomaly_Report.txt`.  
Sau FIM auto, **`show_gdrive_upload_alert_compact()`** in banner ngắn + tương quan EV-001→EV-002→EV-004.

**Lưu ý:** Log EV-004 là **artifact mô phỏng** cho giảng đường; công thức entropy/beacon là **minh họa** (không thay Zeek/RITA production).

---

### 4.6. iMessage — Cảnh báo real-time

**Kích hoạt:** Trong `fire_full_intrusion_response()` và lần đầu FIM daemon phát hiện tamper.

**Nội dung mặc định:**

```text
🚨 CẢNH BÁO FIM: Phát hiện can thiệp tang vật EV-001! Bẫy Canary đã bắt sống tranvanx!
```

**Cấu hình:**

1. Copy `imessage.local.example` → `imessage.local`
2. Đặt `TO=you@icloud.com` hoặc `TO=+84...` hoặc `TO=SELF` (tin gửi cho chính Apple ID trên Mac/iPhone cùng iCloud)
3. Hoặc: `export DFIR_IMESSAGE_TO=...`

**Giới hạn:** Một tin / phiên demo (flag `.imessage_sent`). Cần **Messages.app** đăng nhập iCloud trên Mac thật; sandbox/CI không gửi được.

**Chuỗi tự động sau Cmd+S:**

```text
Hash đổi → verify_engine_core (FIM + Hamming + canary)
         → send_imessage_alert
         → parse EV-004 + log UPLOAD_DRIVE_DETECTED
         → show_gdrive_upload_alert_compact
```

---

## 5. Luồng hoạt động end-to-end

```mermaid
sequenceDiagram
    participant GV as Giảng viên / tranvanx
    participant Word as Microsoft Word
    participant Engine as fim_quantum_trap.sh
    participant Canary as docx_canary.py
    participant Msg as Messages.app

    Engine->>Engine: init_all_labs (wrap, manifest, snapshot)
    Engine->>Word: open EV-001.docx
    loop auto_watch 1s
        Engine->>Engine: SHA256(EV-001)
    end
    GV->>Word: Xóa tên/IP, Cmd+S
    Word->>Engine: Hash ≠ MANIFEST
    Engine->>Engine: verify_engine_core
    Engine->>Canary: decode document.xml
    Canary-->>Engine: CANARY_ID:tranvanx|...
    Engine->>Msg: iMessage alert
    Engine->>Engine: EV-004 compact + hash-chain log
```

---

## 6. Hướng dẫn chạy demo

### 6.1. Yêu cầu môi trường

- **macOS** (khuyến nghị): lệnh `open`, Word/Pages mở `.docx`
- **python3**, **zip/unzip**, **shasum** (macOS có sẵn)
- Terminal **≥100 cột** (preflight cảnh báo nếu nhỏ)
- File gốc **`tailieumat.docx`** cùng thư mục với script
- **Messages + iCloud** nếu muốn iMessage thật

### 6.2. Demo một lần bấm (khuyến nghị lớp)

```bash
cd /Users/halam/Desktop/forensic_demo
chmod +x demo.sh fim_quantum_trap.sh
./demo.sh
```

**Luồng ALL-IN-ONE:**

1. Preflight  
2. Lab 1–3: bọc docx, EV-002/003/004, ảnh đĩa, snapshot, manifest, CoC, hash-chain  
3. Mở EV-001 trong Finder + app mặc định  
4. **Bạn:** xóa `tranvanx` và `192.168.1.105` trên trang bìa → **Cmd+S**  
5. Tự động: FIM đỏ, Hamming, diff bìa, canary, iMessage, cảnh báo Drive  
6. Hỏi rollback snapshot (Y) → quét lại `D_bit=0`  
7. Vào menu lab (có thể thoát `[0]`)

### 6.3. Menu tách bước (giảng sâu)

```bash
./fim_quantum_trap.sh --menu
# hoặc: ./demo.sh --menu
```

| Phím | Chức năng |
|------|-----------|
| **Enter / A** | ALL-IN-ONE (giống `./demo.sh`) |
| **1** | Chỉ Lab 1–3 khởi tạo |
| **2** | Xem MANIFEST, CoC, investigation.log |
| **3** | Quét FIM + hash-chain (không mở Word) |
| **4** | FIM daemon vô hạn (Ctrl+C về menu) |
| **5** | Vai tranvanx: dramatic / Word / tamper nhanh / editor |
| **6** | Rollback từ snapshot |
| **7** | Phân tích mạng Zeek/RITA đầy đủ |
| **8** | Kịch bản dramatic (timeline + Word) |
| **9** | Mở file + auto-watch (nếu đã init) |
| **0** | Thoát |

### 6.4. Kịch bản nói trên lớp (gợi ý)

1. Giới thiệu timeline EV-003: **đột nhập → đọc file → nén → upload**.  
2. Chạy `./demo.sh`, nhấn mạnh **canary vô hình** đã gài lúc thu giữ.  
3. Đóng vai “hắn phi tang” — sửa Word, Cmd+S.  
4. Chỉ terminal: hash đỏ, chữ ký canary, tin iPhone, banner 4,5 GB Drive.  
5. Rollback để lớp thấy integrity phục hồi.

### 6.5. Demo không Word (terminal only)

```bash
./fim_quantum_trap.sh --menu
# [1] init
# [5] → [T] tamper (xóa token hiển thị bằng Python)
# hoặc [3] quét sau khi tự sửa file
```

### 6.6. Reset phiên iMessage

Xóa flag trước mỗi buổi:

```bash
rm -f HoSoPhapY_TranVanX_2026/.imessage_sent
```

Hoặc all-in-one tự `rm` khi bắt đầu.

---

## 7. Khác biệt với `full_report.sh`

Trong cùng workspace, **`forensic_co_ban/full_report.sh`** thuộc **schema tang vật cũ** (EV-001 disk image, `forensic_co_ban/evidence/`, `forensic_co_ban/logs/` riêng). **Engine giảng đường hiện tại** là **`fim_quantum_trap.sh`** + hồ sơ `HoSoPhapY_TranVanX_2026/` + `tailieumat.docx` thật. Không trộn hai cây thư mục khi demo.

---

## 8. Bài học DFIR rút ra

1. **Integrity baseline** (manifest + snapshot RO) là nền mọi phân tích FIM.  
2. **Steganography / canary ở tầng ứng dụng** (OOXML) bổ sung hash — attacker xóa UI vẫn để lại metadata bit.  
3. **Đa nguồn:** doc tamper + event log + zip + firewall correlates timeline — không kết luận từ một log.  
4. **Hash-chain** tăng độ tin cậy nhật ký điều tra (minh họa; production cần HSM/WORM/log tập trung).  
5. **Exfil cloud** thường lộ qua **volume + duration + SNI/dest** khi endpoint đã nghi ngờ.

---

## 9. Tham chiếu file mã nguồn

| Thành phần | File |
|------------|------|
| Engine, FIM, mạng, menu | `fim_quantum_trap.sh` |
| Canary OOXML | `tools/docx_canary.py` |
| Wrapper | `demo.sh` |
| Cấu hình iMessage | `imessage.local`, `imessage.local.example` |
| Kế hoạch lab gốc (tham khảo) | `gemini-code-1792954608453.md` |

---

*Báo cáo sinh cho workspace `forensic_demo` — phục vụ giảng dạy DFIR TechGlobal Corp., không thay thế quy trình điều tra production.*
