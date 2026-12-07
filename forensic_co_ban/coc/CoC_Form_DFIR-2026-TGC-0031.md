# 📋 BIỂU MẪU CHAIN OF CUSTODY (CoC)
## Số vụ án: DFIR-2026-TGC-0031

**Tổ chức:** TechGlobal Corp. — Phòng DFIR / IT Security
**Ngày lập:** 04/10/2026
**Điều tra viên:** Nguyễn Minh Khoa (DFIR Lead)

---

## I. THÔNG TIN VỤ ÁN

| Mục | Nội dung |
|-----|----------|
| Số vụ án | DFIR-2026-TGC-0031 |
| Loại vụ | Insider Data Exfiltration |
| Đối tượng | Trần Văn X (`tranvanx`) — Phòng Kỹ thuật, TechGlobal Corp. |
| Thiết bị thu giữ | Laptop Dell Latitude 5520 — S/N: DLT5520-TGC-2024-0105 |
| Địa điểm thu giữ | Văn phòng TechGlobal Corp., Tầng 8, TP.HCM |
| Thời gian thu giữ | 04/10/2026 — 08:40 |
| Lý do thu giữ | Nghi ngờ sao chép 4.5GB dữ liệu mật lên Google Drive cá nhân |

---

## II. BẢNG GIAO NHẬN CHỨNG CỨ

| Mã EV | Tên Chứng Cứ | Mô Tả | Hash (8 ký tự) | Người Giao | Người Nhận | Thời Gian | Mục Đích |
|-------|-------------|-------|----------------|------------|------------|-----------|---------|
| EV-001 | `EV-001_DiskImage_20MB.dd` | Ảnh đĩa bit-stream (dd) | `cd52d81e` | Preservation_Tech (Lê A) | DFIR_Lead (Nguyễn B) | 04/10 09:00 | Lab 1 — Tạo ảnh đĩa |
| EV-002 | `EV-002_NTFS_MFT_UsnJrnl.bin` | NTFS MFT & USN Journal | `e1be9ab6` | Preservation_Tech (Lê A) | DFIR_Lead (Nguyễn B) | 04/10 09:20 | Phân tích file system |
| EV-003 | `EV-003_Windows_Security.evtx` | Windows Security Event Log | `a6bc539e` | Preservation_Tech (Lê A) | DFIR_Lead (Nguyễn B) | 04/10 09:20 | Event 4624/4634/4663/4688 |
| EV-004 | `EV-004_Chrome_History.sqlite` | Chrome History Database | `1c841ebc` | Preservation_Tech (Lê A) | DFIR_Lead (Nguyễn B) | 04/10 09:20 | Upload drive.google.com |
| EV-005 | `EV-005_Outbound_Drive.pcap` | PCAP traffic 4.5GB | `699fa73c` | SOC_Analyst (Trần C) | DFIR_Lead (Nguyễn B) | 04/10 08:15 | Bằng chứng lưu lượng mạng |
| MANIFEST | `MANIFEST.sha256` | Hash toàn bộ chứng cứ | `e7c0ae60` | DFIR_Lead (Nguyễn B) | Legal Dept. (Phạm D) | 04/10 09:45 | Tài liệu toàn vẹn pháp lý |
| SNAPSHOT | `TechGlobal_Evidence_Snapshot.tar.gz` | Gói chứng cứ hoàn chỉnh | *(xem riêng)* | DFIR_Lead (Nguyễn B) | Evidence Custodian | 04/10 16:30 | Lưu trữ dài hạn |

---

## III. NHẬT KÝ GIAO NHẬN CHI TIẾT

### Lần 1 — EV-005 (SOC → DFIR) | 04/10/2026 08:15
- **Người giao:** Trần Văn C (SOC Analyst)
- **Người nhận:** Nguyễn Minh Khoa (DFIR Lead)
- **Lý do:** Tách xuất PCAP từ hệ thống Zeek/Suricata
- **Tình trạng:** Còn nguyên seal — chưa phân tích

### Lần 2 — EV-001 đến EV-004 (Preservation → DFIR) | 04/10/2026 09:00–09:20
- **Người giao:** Lê Văn A (Preservation Tech)
- **Người nhận:** Nguyễn Minh Khoa (DFIR Lead)
- **Thiết bị:** Write-Blocker Tableau T35u (SN-TB35U-2024-0033)
- **Tình trạng:** SHA-256 kiểm chứng khớp

### Lần 3 — MANIFEST (DFIR → Legal) | 04/10/2026 09:45
- **Người giao:** Nguyễn Minh Khoa (DFIR Lead)
- **Người nhận:** Phạm Thị D (Legal Dept.)
- **Mục đích:** Tài liệu pháp lý cho thủ tục kỷ luật

### Lần 4 — Snapshot (DFIR → Evidence Custodian) | 04/10/2026 16:30
- **Người giao:** Nguyễn Minh Khoa (DFIR Lead)
- **Người nhận:** Vũ Văn E (Evidence Custodian)
- **Mục đích:** Lưu trữ dài hạn — Evidence Room P.B01

---

## IV. THIẾT BỊ & CÔNG CỤ

| Thiết bị/Công cụ | Mục đích | Phiên bản/Serial |
|------------------|----------|------------------|
| Write-Blocker Tableau T35u | Ngăn ghi vào đĩa gốc | SN-TB35U-2024-0033 |
| `dd` (GNU coreutils 8.32) | Tạo ảnh bit-stream | — |
| `shasum -a 256` | Tính hash SHA-256 | macOS built-in |
| Autopsy 4.21.0 | Phân tích file system | — |
| Wireshark 4.2.0 | Phân tích PCAP | — |

---

## V. XÁC NHẬN TOÀN VẸN

> **Nguyên tắc:** Không phân tích trực tiếp bản gốc — mọi thao tác trên `working/`.

**Ký tên:** Nguyễn Minh Khoa (DFIR Lead) | **Ngày:** 04/10/2026
