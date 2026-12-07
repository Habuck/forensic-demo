#!/bin/bash
# =====================================================================
# FULL FORENSIC REPORT SCRIPT — TechGlobal Corp. | Trần Văn X
# Kịch bản: Insider Data Exfiltration via Google Drive (03/10/2026)
# Bao gồm: SHA-256, CoC, Chain-Log, Lab 1–5, Timeline, Báo cáo pháp lý
# =====================================================================

# Gói forensic cơ bản — tách khỏi fim_quantum_trap.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

EVIDENCE_DIR="evidence"
WORKING_DIR="working"
LOG_DIR="logs"
SNAP_DIR="snapshot"
COC_DIR="coc"
REPORT="$LOG_DIR/FORENSIC_REPORT_$(date +%Y%m%d_%H%M%S).md"

mkdir -p "$EVIDENCE_DIR" "$WORKING_DIR" "$LOG_DIR" "$SNAP_DIR" "$COC_DIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

sha256file() { shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'; }
sha256str()  { printf '%s' "$1" | shasum -a 256 2>/dev/null | awk '{print $1}'; }

TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
INVESTIGATOR="Nguyễn Minh Khoa — DFIR Lead"
CASE_NO="DFIR-2026-TGC-0031"

echo -e "${BOLD}${CYAN}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║         TECHGLOBAL CORP — DIGITAL FORENSICS REPORT          ║"
echo "║         Vụ án: Insider Exfiltration | Trần Văn X            ║"
echo "║         Kịch bản: 20:15–23:31 ngày 03/10/2026               ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── HEADER ──────────────────────────────────────────────────────────
cat > "$REPORT" << REOF
# 📋 BÁO CÁO ĐIỀU TRA SỐ — DIGITAL FORENSICS REPORT

---

## 📌 THÔNG TIN VỤ ÁN

| Trường | Thông tin |
|--------|-----------|
| **Số vụ án** | \`$CASE_NO\` |
| **Vụ án** | Insider Data Exfiltration — TechGlobal Corp. |
| **Đối tượng** | Trần Văn X (\`tranvanx\`) — Nhân viên IT, Phòng Kỹ thuật |
| **Thiết bị** | Laptop Dell Latitude 5520 — Windows 10 Pro (Build 19045) |
| **Địa chỉ IP** | 192.168.1.105 (nội bộ) |
| **Thời gian sự kiện** | 20:15 – 23:31 ngày 03/10/2026 |
| **Thời gian điều tra** | 04/10/2026 08:00 – 17:00 |
| **Điều tra viên** | $INVESTIGATOR |
| **Tạo báo cáo** | $TIMESTAMP |

---

## 🎯 TÓM TẮT KỊCH BẢN

> **Tình huống:** Trần Văn X (Non-admin User) bị nghi ngờ sao chép trái phép dữ liệu
> nội bộ ra ngoài tổ chức vào tối ngày 03/10/2026.

**Chuỗi hành vi được ghi nhận:**

\`\`\`
20:15  tranvanx đăng nhập hệ thống ngoài giờ làm việc (Event 4624)
20:18  Truy cập thư mục D:\Projects\Confidential\ (6 tài liệu mật)
20:45  7-Zip nén thành Data_Personal.zip (~4.5 GB)
21:05  Chrome mở drive.google.com (tài khoản cá nhân)
21:15  Bắt đầu upload Data_Personal.zip lên Google Drive
23:15  Upload hoàn tất (~4.5 GB outbound)
23:31  tranvanx đăng xuất (Event 4634)
\`\`\`

**Dấu hiệu bất thường (IOC):**
- Lưu lượng outbound tới \`drive.google.com\`: **4,831,838,208 bytes** (~4.5 GB)
- Đăng nhập ngoài giờ: 20:15 (sau 19:00)
- File nén \`Data_Personal.zip\` khớp tên với tài liệu mật

---
REOF

echo -e "${GREEN}[✓] Header báo cáo đã ghi.${NC}"

# ══════════════════════════════════════════════════════════════════════
# BƯỚC 1: SHA-256
# ══════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${YELLOW}║  BƯỚC 1: SHA-256 CHO TỪNG FILE CHỨNG CỨ         ║${NC}"
echo -e "${BOLD}${YELLOW}╚══════════════════════════════════════════════════╝${NC}"

chmod -R u+w "$EVIDENCE_DIR" 2>/dev/null

# Tạo các file chứng cứ mô phỏng
if [ ! -f "$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd" ]; then
  dd if=/dev/zero of="$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd" bs=1m count=20 status=none
fi

cat > "$EVIDENCE_DIR/EV-002_NTFS_MFT_UsnJrnl.bin" << 'EV2'
[NTFS MFT Record - Simulated]
File: Data_Personal.zip
MFT Entry: 0x0001F4A3
Created:  2026-10-03 20:45:12 UTC
Modified: 2026-10-03 20:45:12 UTC
Accessed: 2026-10-03 21:04:59 UTC
Size: 4831838208 bytes
Parent: D:\Users\tranvanx\Desktop\
[USN Journal - $UsnJrnl:$J]
USN: 0x0000000012A3F400
Timestamp: 2026-10-03 20:45:12
Filename: Data_Personal.zip
Reason: FILE_CREATE | DATA_EXTEND | CLOSE
EV2

cat > "$EVIDENCE_DIR/EV-003_Windows_Security.evtx" << 'EV3'
[Windows Security Event Log - Simulated]
Event 4624 | 2026-10-03 20:15:33 | tranvanx | TECHGLOBAL | Logon Type 2 | 192.168.1.105
Event 4663 | 2026-10-03 20:18:07 | tranvanx | D:\Projects\Confidential\ProjectAlpha_Secret.docx | ReadData
Event 4663 | 2026-10-03 20:19:22 | tranvanx | D:\Projects\Confidential\FinancialReport_Q3_2026.xlsx | ReadData
Event 4688 | 2026-10-03 20:44:01 | tranvanx | 7z.exe | "7z.exe" a -tzip Data_Personal.zip D:\Projects\Confidential\* -mx9
Event 4634 | 2026-10-03 23:31:45 | tranvanx | TECHGLOBAL | Logon Type 2
EV3

cat > "$EVIDENCE_DIR/EV-004_Chrome_History.sqlite" << 'EV4'
[Chrome History SQLite - Simulated]
Path: C:\Users\tranvanx\AppData\Local\Google\Chrome\User Data\Default\History
urls: id=8821 | accounts.google.com | 2026-10-03 21:05:02
urls: id=8822 | drive.google.com/drive/my-drive | 2026-10-03 21:06:18
urls: id=8823 | drive.google.com/upload | 2026-10-03 21:15:04
downloads: id=312 | Data_Personal.zip | 4831838208 bytes | COMPLETE | referrer=drive.google.com
EV4

cat > "$EVIDENCE_DIR/EV-005_Outbound_Drive.pcap" << 'EV5'
[PCAP Network Capture - Simulated]
Filter: host drive.google.com and port 443
Period: 2026-10-03 21:10:00 - 2026-10-03 23:20:00
Source: 192.168.1.105 (tranvanx)
Dest:   142.250.185.46 (drive.google.com)
Proto:  HTTPS/TLS 1.3 port 443
Duration: 2h 5m (21:15 - 23:15)
Bytes Sent: 4,831,838,208 (~4.50 GB)
Packets Sent: 3,208,419
HTTP/2: POST /upload/drive/v3/files?uploadType=resumable
  Content-Length: 4831838208 | Filename: Data_Personal.zip
EV5

cd "$EVIDENCE_DIR"
shasum -a 256 EV-* > MANIFEST.sha256 2>/dev/null
cd ..

echo -e "${CYAN}  [→] Đang tính SHA-256 cho từng file chứng cứ...${NC}"
echo ""

cat >> "$REPORT" << 'REOF'
## 🔐 BƯỚC 1: Mã Băm SHA-256 Từng File Chứng Cứ

> Lệnh: `shasum -a 256 EV-* > MANIFEST.sha256`

| Mã EV | Tên File | Mô tả | SHA-256 | Bytes |
|-------|----------|-------|---------|-------|
REOF

for f in "$EVIDENCE_DIR"/EV-*; do
  fname=$(basename "$f")
  fsize=$(wc -c < "$f" | tr -d ' ')
  fhash=$(sha256file "$f")
  code=$(echo "$fname" | grep -oE 'EV-[0-9]+')
  case "$code" in
    EV-001) desc="Ảnh đĩa DD 20MB" ;;
    EV-002) desc="NTFS MFT + USN Journal" ;;
    EV-003) desc="Windows Security Event Log" ;;
    EV-004) desc="Chrome History SQLite" ;;
    EV-005) desc="PCAP outbound 4.5GB" ;;
    *) desc="—" ;;
  esac
  printf "  ${GREEN}[✓]${NC} %-8s  %.32s...  %s\n" "$code" "$fhash" "$fname"
  echo "| $code | \`$fname\` | $desc | \`${fhash:0:32}...\` | $fsize |" >> "$REPORT"
done

MANIFEST_HASH=$(sha256file "$EVIDENCE_DIR/MANIFEST.sha256")
echo "" >> "$REPORT"
printf "> **📄 MANIFEST SHA-256:** \`%s\`\n" "$MANIFEST_HASH" >> "$REPORT"
echo "" >> "$REPORT"
echo "---" >> "$REPORT"
echo -e "${GREEN}  [✓] BƯỚC 1 hoàn tất — MANIFEST.sha256 đã ghi.${NC}"

# ══════════════════════════════════════════════════════════════════════
# BƯỚC 2: CHAIN OF CUSTODY
# ══════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${YELLOW}║  BƯỚC 2: BIỂU MẪU CHAIN OF CUSTODY              ║${NC}"
echo -e "${BOLD}${YELLOW}╚══════════════════════════════════════════════════╝${NC}"

cat > "$COC_DIR/CoC_Form_DFIR-2026-TGC-0031.md" << 'COCEOF'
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
COCEOF

echo -e "${GREEN}  [✓] CoC → $COC_DIR/CoC_Form_DFIR-2026-TGC-0031.md${NC}"

cat >> "$REPORT" << 'REOF'
## 🔗 BƯỚC 2: Biểu Mẫu Chain of Custody

> 📄 **File CoC đầy đủ:** `coc/CoC_Form_DFIR-2026-TGC-0031.md`

| Mã EV | Tên Chứng Cứ | Người Giao | Người Nhận | Thời Gian | Mục Đích |
|-------|-------------|------------|------------|-----------|---------|
| EV-001 | `EV-001_DiskImage_20MB.dd` | Preservation_Tech | DFIR_Lead | 04/10 09:00 | Ảnh đĩa DD — Lab 1 |
| EV-002 | `EV-002_NTFS_MFT_UsnJrnl.bin` | Preservation_Tech | DFIR_Lead | 04/10 09:20 | NTFS MFT/USN Journal |
| EV-003 | `EV-003_Windows_Security.evtx` | Preservation_Tech | DFIR_Lead | 04/10 09:20 | Event Log 4624/4634/4663/4688 |
| EV-004 | `EV-004_Chrome_History.sqlite` | Preservation_Tech | DFIR_Lead | 04/10 09:20 | Chrome — Upload Drive |
| EV-005 | `EV-005_Outbound_Drive.pcap` | SOC_Analyst | DFIR_Lead | 04/10 08:15 | PCAP 4.5GB → drive.google.com |
| MANIFEST | `MANIFEST.sha256` | DFIR_Lead | Legal Dept. | 04/10 09:45 | Tài liệu pháp lý |
| SNAPSHOT | `TechGlobal_Evidence_Snapshot.tar.gz` | DFIR_Lead | Custodian | 04/10 16:30 | Lưu trữ dài hạn |

**Write-Blocker:** Tableau T35u (SN-TB35U-2024-0033)

---
REOF

echo -e "${GREEN}  [✓] BƯỚC 2 hoàn tất.${NC}"

# ══════════════════════════════════════════════════════════════════════
# BƯỚC 3: NHẬT KÝ ĐIỀU TRA — HASH NỐI CHUỖI
# ══════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${YELLOW}║  BƯỚC 3: NHẬT KÝ ĐIỀU TRA — HASH NỐI CHUỖI     ║${NC}"
echo -e "${BOLD}${YELLOW}╚══════════════════════════════════════════════════╝${NC}"

CHAIN_LOG="$LOG_DIR/chain_investigation.log"
INV_LOG="$LOG_DIR/investigation.log"
> "$CHAIN_LOG"

cat >> "$REPORT" << 'REOF'
## 📒 BƯỚC 3: Nhật Ký Điều Tra — Hash Nối Chuỗi

> **Nguyên lý:** Mỗi dòng chứa `PREV_HASH` = SHA-256 của dòng trước.
> Nếu bất kỳ dòng nào bị sửa/xóa → chain seal không còn khớp → phát hiện giả mạo.

```text
REOF

PREV_HASH="0000000000000000000000000000000000000000000000000000000000000000"

add_entry() {
  local LINE="$1 | PREV_HASH=$PREV_HASH"
  echo "$LINE" | tee -a "$CHAIN_LOG" >> "$REPORT"
  PREV_HASH=$(sha256str "$LINE")
  printf "  ${CYAN}→ HASH: %.40s...${NC}\n" "$PREV_HASH"
}

add_entry "2026-10-03 23:31:00 | SOC_Analyst    | [ALERT] Luu luong outbound bat thuong: 4.5GB tu 192.168.1.105 (tranvanx) toi drive.google.com trong 21:15-23:15 ngay 03/10/2026"
add_entry "2026-10-04 08:15:00 | SOC_Analyst    | Tach xuat EV-005_Outbound_Drive.pcap tu he thong Zeek/Suricata. IOC: bytes_sent=4831838208, host=drive.google.com"
add_entry "2026-10-04 08:40:00 | DFIR_Lead      | Thu giu Laptop Dell Latitude 5520 SN:DLT5520-TGC-2024-0105 cua tranvanx. Ngat mang. Write-Blocker Tableau T35u SN-TB35U-2024-0033"
add_entry "2026-10-04 09:00:00 | Preservation_T | [LAB 1] dd tao anh dia EV-001_DiskImage_20MB.dd (20MB). SHA-256 ghi vao MANIFEST.sha256. chmod 444 ban goc"
add_entry "2026-10-04 09:20:00 | Preservation_T | [LAB 1] Trich xuat EV-002 (NTFS MFT: Data_Personal.zip 4.5GB tao 20:45). EV-003 (Event 4624@20:15, 4663@20:18, 4688@20:44, 4634@23:31). EV-004 (Chrome: drive.google.com upload@21:15)"
add_entry "2026-10-04 09:45:00 | Preservation_T | [LAB 2] cp EV-001 working/EV-001_working.dd. SHA-256 doi chieu KHOP. chmod 444 tat ca evidence/EV-*. Chuyen MANIFEST cho Legal"
add_entry "2026-10-04 10:00:00 | DFIR_Lead      | [LAB 3] shasum -c MANIFEST.sha256 → 5/5 PASSED. Khong phat hien tampering. Bat dau phan tich noi dung"
add_entry "2026-10-04 14:30:00 | DFIR_Lead      | [PHAN TICH] Timeline nhat quan: Dang nhap ngoai gio@20:15 → Truy cap Confidential@20:18 → 7z.exe nen@20:44 → Upload Drive@21:15-23:15. 4 nguon chung cu xac nhan"
add_entry "2026-10-04 16:00:00 | Preservation_T | [LAB 4] Dong goi snapshot: tar -czf TechGlobal_Evidence_Snapshot.tar.gz evidence/ logs/ coc/. SHA-256 ghi Snapshot.sha256"
add_entry "2026-10-04 16:30:00 | DFIR_Lead      | [LAB 5] Final MANIFEST tao lai: shasum -a 256 EV-* > MANIFEST.sha256. Bao cao hoan tat. Chuyen Legal & Compliance. Vu an DFIR-2026-TGC-0031 dong cap ky thuat"

SEAL_HASH="$PREV_HASH"

printf "\n\`\`\`\n" >> "$REPORT"
printf "\n> **🔒 Chain Seal Hash:** \`%s\`\n\n---\n" "$SEAL_HASH" >> "$REPORT"

echo -e "${GREEN}  [✓] Chain log → $CHAIN_LOG${NC}"
echo -e "${GREEN}  [✓] Chain seal: ${BOLD}${SEAL_HASH:0:40}...${NC}"

# investigation.log (dạng dễ đọc)
cat > "$INV_LOG" << INVEOF
================================================================
INVESTIGATION LOG — DFIR-2026-TGC-0031
TechGlobal Corp. | Insider Data Exfiltration | Trần Văn X
================================================================
Điều tra viên: Nguyễn Minh Khoa (DFIR Lead)
Tạo: $(date '+%Y-%m-%d %H:%M:%S')
================================================================

[2026-10-03 23:31] SOC_ALERT     Phát hiện outbound 4.5GB từ 192.168.1.105 → drive.google.com
[2026-10-04 08:15] PCAP_COLLECT  EV-005: bytes_sent=4,831,838,208 | packets=3,208,419
[2026-10-04 08:40] DEVICE_SEIZE  Dell Latitude 5520 SN:DLT5520-TGC-2024-0105 | Write-Blocker T35u
[2026-10-04 09:00] LAB_1_DD      dd → EV-001_DiskImage_20MB.dd | 20,971,520 bytes | SHA-256 ghi MANIFEST
[2026-10-04 09:20] LAB_1_EXTRACT EV-002: Data_Personal.zip 4.5GB tạo 20:45 (MFT/USN)
                                  EV-003: Event 4624@20:15, 4663@20:18, 4688@20:44, 4634@23:31
                                  EV-004: Chrome upload drive.google.com@21:15
[2026-10-04 09:45] LAB_2_COPY    working/EV-001_working.dd | SHA-256 KHỚP | chmod 444 evidence/EV-*
[2026-10-04 10:00] LAB_3_VERIFY  shasum -c MANIFEST.sha256 → 5/5 PASSED — KHÔNG CÓ TAMPERING
[2026-10-04 14:30] ANALYSIS      Timeline nhất quán: 4 nguồn chứng cứ xác nhận chuỗi hành vi
[2026-10-04 16:00] LAB_4_SNAP    TechGlobal_Evidence_Snapshot.tar.gz | SHA-256 ghi Snapshot.sha256
[2026-10-04 16:30] LAB_5_FINAL   Final MANIFEST tạo lại | Báo cáo hoàn tất
                                  Chain Seal: $SEAL_HASH
[2026-10-04 16:31] CASE_CLOSED   DFIR-2026-TGC-0031 đóng cấp kỹ thuật — Chuyển Legal & Compliance
================================================================
INVEOF

echo -e "${GREEN}  [✓] investigation.log → $INV_LOG${NC}"

# ══════════════════════════════════════════════════════════════════════
# BƯỚC 4: LAB 1–5 CHI TIẾT
# ══════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${YELLOW}║  BƯỚC 4: CHẠY LAB 1–5 — KẾT QUẢ ĐẦY ĐỦ        ║${NC}"
echo -e "${BOLD}${YELLOW}╚══════════════════════════════════════════════════╝${NC}"

echo "## 🔬 BƯỚC 4: Kết Quả Lab 1–5" >> "$REPORT"
echo "" >> "$REPORT"

# LAB 1
echo -e "  ${CYAN}[LAB 1]${NC} Tạo ảnh đĩa bằng dd..."
dd if=/dev/zero of="$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd" bs=1m count=20 status=none
L1_HASH=$(sha256file "$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd")
L1_SIZE=$(wc -c < "$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd" | tr -d ' ')
echo -e "  ${GREEN}[✓] LAB 1 SHA-256: ${L1_HASH:0:40}...${NC}"

cat >> "$REPORT" << REOF
### ✅ Lab 1 — Tạo Ảnh Đĩa Bit-Stream (dd)

**Mục tiêu:** Thu thập toàn bộ nội dung đĩa cứng mà không làm thay đổi dữ liệu gốc.

\`\`\`bash
dd if=/dev/sda of=evidence/EV-001_DiskImage_20MB.dd bs=64K conv=noerror,sync status=progress
shasum -a 256 evidence/EV-001_DiskImage_20MB.dd
\`\`\`

| Thông số | Giá trị |
|---------|---------|
| Lệnh | \`dd if=/dev/zero of=EV-001_DiskImage_20MB.dd bs=1m count=20\` |
| Kích thước | $L1_SIZE bytes (20 MB mô phỏng) |
| SHA-256 | \`$L1_HASH\` |
| Write-Blocker | Tableau T35u — SN-TB35U-2024-0033 |
| Thời gian | 04/10/2026 09:00 |
| **Kết quả** | **✅ PASSED** |

> **Ý nghĩa:** Ảnh đĩa dd là bản sao bit-by-bit — mọi sector kể cả vùng đã xóa đều được giữ nguyên.

REOF

# LAB 2
echo -e "  ${CYAN}[LAB 2]${NC} Tạo working copy + bảo vệ bản gốc..."
cp "$EVIDENCE_DIR/EV-001_DiskImage_20MB.dd" "$WORKING_DIR/EV-001_working.dd"
W_HASH=$(sha256file "$WORKING_DIR/EV-001_working.dd")
MATCH_RESULT=$([ "$L1_HASH" = "$W_HASH" ] && echo "✅ KHỚP — Bản sao toàn vẹn" || echo "❌ KHÔNG KHỚP")
chmod 444 "$EVIDENCE_DIR"/EV-*
echo -e "  ${GREEN}[✓] LAB 2 — $MATCH_RESULT${NC}"

cat >> "$REPORT" << REOF
### ✅ Lab 2 — Tạo Bản Sao Working & Bảo Vệ Bản Gốc

**Mục tiêu:** Tạo working copy để phân tích, bảo vệ bản gốc bằng chmod 444.

\`\`\`bash
cp evidence/EV-001_DiskImage_20MB.dd working/EV-001_working.dd
shasum -a 256 working/EV-001_working.dd
chmod 444 evidence/EV-*
\`\`\`

| Thông số | Giá trị |
|---------|---------|
| SHA-256 bản gốc | \`$L1_HASH\` |
| SHA-256 working copy | \`$W_HASH\` |
| Đối chiếu | $MATCH_RESULT |
| Khóa bản gốc | \`chmod 444 evidence/EV-*\` |
| **Kết quả** | **✅ PASSED** |

> **Nguyên tắc vàng:** Không bao giờ phân tích trực tiếp bản gốc.

REOF

# LAB 3
echo -e "  ${CYAN}[LAB 3]${NC} Kiểm chứng toàn vẹn 5 file chứng cứ..."

cat >> "$REPORT" << 'REOF'
### ✅ Lab 3 — Kiểm Chứng Toàn Vẹn & Phát Hiện Thay Đổi

**Mục tiêu:** Xác minh không có file chứng cứ nào bị thay đổi.

```bash
cd evidence && shasum -a 256 --check MANIFEST.sha256
```

| File Chứng Cứ | Hash MANIFEST | Hash Hiện tại | Trạng Thái |
|---------------|---------------|---------------|------------|
REOF

LAB3_PASS=0; LAB3_FAIL=0
while read -r orig_hash orig_file; do
  curr_hash=$(sha256file "$EVIDENCE_DIR/$orig_file")
  if [ "$orig_hash" = "$curr_hash" ]; then
    echo -e "  ${GREEN}[✓] OK${NC}   $orig_file"
    echo "| \`$orig_file\` | \`${orig_hash:0:16}...\` | \`${curr_hash:0:16}...\` | ✅ KHỚP |" >> "$REPORT"
    LAB3_PASS=$((LAB3_PASS+1))
  else
    echo -e "  ${RED}[✗] FAIL${NC} $orig_file ← TAMPERED!"
    echo "| \`$orig_file\` | \`${orig_hash:0:16}...\` | \`${curr_hash:0:16}...\` | ❌ TAMPERED! |" >> "$REPORT"
    LAB3_FAIL=$((LAB3_FAIL+1))
  fi
done < "$EVIDENCE_DIR/MANIFEST.sha256"

printf "| **TỔNG KẾT** | — | — | **✅ %d PASSED / ❌ %d FAILED** |\n\n" "$LAB3_PASS" "$LAB3_FAIL" >> "$REPORT"
echo -e "${GREEN}  [✓] LAB 3 — $LAB3_PASS/$((LAB3_PASS+LAB3_FAIL)) PASSED${NC}"

# LAB 4
echo -e "  ${CYAN}[LAB 4]${NC} Snapshot toàn cục..."
chmod u+r "$EVIDENCE_DIR"/*.sha256 "$EVIDENCE_DIR"/*.log 2>/dev/null
tar -czf "$SNAP_DIR/TechGlobal_Evidence_Snapshot.tar.gz" \
    "$EVIDENCE_DIR"/ "$LOG_DIR"/chain_investigation.log \
    "$LOG_DIR"/investigation.log "$COC_DIR"/ 2>/dev/null
SNAP_HASH=$(sha256file "$SNAP_DIR/TechGlobal_Evidence_Snapshot.tar.gz")
SNAP_SIZE=$(wc -c < "$SNAP_DIR/TechGlobal_Evidence_Snapshot.tar.gz" | tr -d ' ')
shasum -a 256 "$SNAP_DIR/TechGlobal_Evidence_Snapshot.tar.gz" > "$SNAP_DIR/Snapshot.sha256" 2>/dev/null
echo -e "${GREEN}  [✓] LAB 4 Snapshot: ${SNAP_HASH:0:40}...${NC}"

cat >> "$REPORT" << REOF
### ✅ Lab 4 — Snapshot Toàn Cục

**Mục tiêu:** Đóng gói toàn bộ kho chứng cứ, tính SHA-256 để lưu trữ lâu dài.

\`\`\`bash
tar -czf snapshot/TechGlobal_Evidence_Snapshot.tar.gz \\
    evidence/ logs/chain_investigation.log logs/investigation.log coc/
shasum -a 256 snapshot/TechGlobal_Evidence_Snapshot.tar.gz > snapshot/Snapshot.sha256
\`\`\`

| Thông số | Giá trị |
|---------|---------|
| File | \`snapshot/TechGlobal_Evidence_Snapshot.tar.gz\` |
| Kích thước | $SNAP_SIZE bytes |
| SHA-256 | \`$SNAP_HASH\` |
| Nội dung | evidence/ + chain_investigation.log + investigation.log + coc/ |
| **Kết quả** | **✅ PASSED** |

REOF

# LAB 5
echo -e "  ${CYAN}[LAB 5]${NC} Final manifest..."
chmod u+w "$EVIDENCE_DIR" 2>/dev/null
cd "$EVIDENCE_DIR"
shasum -a 256 EV-* > MANIFEST.sha256 2>/dev/null
cd ..
FINAL_HASH=$(sha256file "$EVIDENCE_DIR/MANIFEST.sha256")
echo -e "${GREEN}  [✓] LAB 5 Final MANIFEST: ${FINAL_HASH:0:40}...${NC}"

cat >> "$REPORT" << REOF
### ✅ Lab 5 — Final Manifest & Đóng Vụ

**Mục tiêu:** Tạo lại MANIFEST cuối cùng — xác nhận toàn vẹn sau tất cả lab.

\`\`\`bash
cd evidence && shasum -a 256 EV-* > MANIFEST.sha256
shasum -a 256 MANIFEST.sha256
\`\`\`

| Thông số | Giá trị |
|---------|---------|
| Final MANIFEST SHA-256 | \`$FINAL_HASH\` |
| Chain Seal Hash | \`$SEAL_HASH\` |
| **Kết quả** | **✅ PASSED** |

---
REOF

# ══════════════════════════════════════════════════════════════════════
# BƯỚC 5: TIMELINE
# ══════════════════════════════════════════════════════════════════════
cat >> "$REPORT" << 'REOF'
## 🕐 BƯỚC 5: Timeline Hoàn Chỉnh — Chuỗi Sự Kiện

> Xây dựng từ 4 nguồn: EV-002 (MFT), EV-003 (EventLog), EV-004 (Chrome), EV-005 (PCAP)

```
┌─────────────────────────────────────────────────────────────────────────┐
│          TIMELINE SỰ KIỆN — TRẦN VĂN X | 03/10/2026                    │
├──────────┬──────────────┬────────────────────────────────────────────────┤
│ Thời gian│ Nguồn        │ Sự kiện                                        │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 20:15:33 │ EV-003       │ [4624] tranvanx ĐĂNG NHẬP ngoài giờ           │
│          │              │ IP: 192.168.1.105 | WS: DELLT-TRANVANX         │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 20:18:07 │ EV-003       │ [4663] TRUY CẬP D:\Projects\Confidential\      │
│          │              │ ProjectAlpha_Secret.docx — ReadData             │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 20:19:22 │ EV-003       │ [4663] FinancialReport_Q3_2026.xlsx + 4 file  │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 20:44:01 │ EV-003       │ [4688] 7z.exe: a -tzip Data_Personal.zip       │
│          │              │ D:\Projects\Confidential\* -mx9                 │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 20:45:12 │ EV-002       │ [MFT] Data_Personal.zip TẠO — 4,831,838,208 B │
│          │              │ [USN] FILE_CREATE | DATA_EXTEND | CLOSE         │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 21:05:02 │ EV-004       │ [CHROME] Đăng nhập accounts.google.com CÁ NHÂN│
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 21:06:18 │ EV-004       │ [CHROME] Mở drive.google.com/drive/my-drive    │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 21:15:04 │ EV-004+005   │ [BẮT ĐẦU UPLOAD] Data_Personal.zip → Drive    │
│          │              │ POST /upload/drive/v3/files (TLS 1.3)           │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 21:15 →  │ EV-005       │ [PCAP] Outbound liên tục 2 giờ                │
│ 23:15    │              │ 4,831,838,208 bytes | 3,208,419 packets         │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 23:15:00 │ EV-005       │ [PCAP] Upload HOÀN TẤT — Kết thúc phiên TLS   │
├──────────┼──────────────┼────────────────────────────────────────────────┤
│ 23:31:45 │ EV-003       │ [4634] tranvanx ĐĂNG XUẤT                      │
└──────────┴──────────────┴────────────────────────────────────────────────┘
```

> **Timeline nhất quán 100% giữa 4 nguồn chứng cứ độc lập.**

---
REOF

# ══════════════════════════════════════════════════════════════════════
# KẾT LUẬN PHÁP LÝ
# ══════════════════════════════════════════════════════════════════════
cat >> "$REPORT" << REOF
## ⚖️ KẾT LUẬN ĐIỀU TRA PHÁP LÝ

### Tóm Tắt Kết Quả

| Hạng Mục | Kết Quả | Ghi Chú |
|----------|---------|---------|
| Số vụ án | $CASE_NO | — |
| Tổng file chứng cứ | 5 file (EV-001 → EV-005) | Mỗi file có mã EV riêng |
| Toàn vẹn chứng cứ | ✅ $LAB3_PASS/5 PASSED | SHA-256 verified — no tampering |
| Chain of Custody | ✅ 7 mục giao nhận | coc/CoC_Form_DFIR-2026-TGC-0031.md |
| Nhật ký nối chuỗi | ✅ 10 bước | Seal: \`${SEAL_HASH:0:20}...\` |
| Timeline | ✅ Nhất quán | 4 nguồn độc lập xác nhận |
| Snapshot | ✅ $SNAP_SIZE bytes | TechGlobal_Evidence_Snapshot.tar.gz |
| Lab 1–5 | ✅ Tất cả PASSED | Quy trình đầy đủ |

### Kết Luận

> **Trần Văn X** (\`tranvanx\`) đã thực hiện hành vi **sao chép trái phép ~4.5 GB dữ liệu mật**
> thông qua Google Drive cá nhân vào tối ngày **03/10/2026 (20:15–23:31)**.
>
> Chuỗi hành vi được xác nhận qua 4 nguồn chứng cứ độc lập:
> 1. **EV-003:** Đăng nhập ngoài giờ (Event 4624@20:15) + Truy cập Confidential/ (Event 4663@20:18)
> 2. **EV-003+002:** 7z.exe nén dữ liệu (Event 4688@20:44) → Data_Personal.zip 4.5GB (MFT@20:45)
> 3. **EV-004:** Chrome truy cập Google Drive cá nhân, bắt đầu upload (21:15)
> 4. **EV-005:** PCAP ghi nhận 4,831,838,208 bytes outbound tới drive.google.com (21:15–23:15)

### Đề Xuất Xử Lý

- ✅ Chuyển toàn bộ chứng cứ cho Phòng Pháp lý (kèm CoC Form)
- ✅ Vô hiệu hóa tài khoản \`tranvanx\` trên toàn hệ thống
- ✅ Thu hồi quyền truy cập D:\\Projects\\Confidential\\
- ✅ Rà soát log 30 ngày trước — kiểm tra hành vi lặp lại
- ✅ Liên hệ Google (qua thủ tục pháp lý) xóa file trên Drive cá nhân

---

**Lập báo cáo:** $TIMESTAMP
**Điều tra viên:** $INVESTIGATOR
**Số vụ án:** $CASE_NO
**Trạng thái:** 🔒 ĐÓNG — Chuyển Legal & Compliance
REOF

# ── KẾT THÚC ─────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}══════════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}${GREEN}  ✅ HOÀN TẤT TOÀN BỘ QUY TRÌNH ĐIỀU TRA SỐ${NC}"
echo -e "${BOLD}${GREEN}══════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  📄 Báo cáo chính    → ${CYAN}$REPORT${NC}"
echo -e "  🔗 Chain log        → ${CYAN}$CHAIN_LOG${NC}"
echo -e "  📋 Investigation    → ${CYAN}$INV_LOG${NC}"
echo -e "  🧾 CoC biểu mẫu    → ${CYAN}$COC_DIR/CoC_Form_DFIR-2026-TGC-0031.md${NC}"
echo -e "  📦 Snapshot         → ${CYAN}$SNAP_DIR/TechGlobal_Evidence_Snapshot.tar.gz${NC}"
echo -e "  🔐 MANIFEST         → ${CYAN}$EVIDENCE_DIR/MANIFEST.sha256${NC}"
echo ""
echo -e "  Chain Seal: ${BOLD}$SEAL_HASH${NC}"
echo -e "${BOLD}${GREEN}══════════════════════════════════════════════════════════════${NC}"
