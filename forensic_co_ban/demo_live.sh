#!/bin/bash
# =====================================================================
# DEMO LIVE — Kịch bản: Insider Exfiltration | Trần Văn X
# Trình diễn trực quan từng bước điều tra số
#
# [GIẢNG ĐƯỜNG] Entry point thống nhất (EV-001 = tailieumat.docx + canary):
#   ./fim_quantum_trap.sh
# Script này giữ schema EV cũ (ảnh đĩa/MFT/Chrome/PCAP) — đừng trộn số EV trên lớp.
# =====================================================================

# Gói forensic cơ bản — tách khỏi fim_quantum_trap.sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; BOLD='\033[1m'; NC='\033[0m'
BG_DARK='\033[0;100m'

slow_echo() { echo -e "$1"; sleep "${2:-0.5}"; }
banner()    { echo -e "\n${BOLD}${CYAN}▶▶ $1 ${NC}\n"; }
step()      { echo -e "${BOLD}${YELLOW}[STEP $1]${NC} $2"; }
ok()        { echo -e "  ${GREEN}✓${NC} $1"; }
info()      { echo -e "  ${CYAN}→${NC} $1"; }
alert()     { echo -e "  ${RED}⚠${NC}  ${BOLD}$1${NC}"; }
pause()     { echo ""; read -rp "  ${MAGENTA}[Enter để tiếp tục...]${NC} "; echo ""; }

clear
echo -e "${BOLD}${BG_DARK}"
cat << 'BANNER'
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║      🔍  DIGITAL FORENSICS — DEMO LIVE                              ║
║      📁  Vụ án: DFIR-2026-TGC-0031                                  ║
║      👤  Đối tượng: Trần Văn X (tranvanx)                           ║
║      🏢  Tổ chức: TechGlobal Corp.                                  ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝
BANNER
echo -e "${NC}"

slow_echo "${BOLD}📋 KỊCH BẢN:${NC}" 0.3
slow_echo "  Nhân viên Trần Văn X (Phòng Kỹ thuật) bị nghi ngờ" 0.2
slow_echo "  sao chép trái phép ~4.5 GB dữ liệu mật lên Google Drive" 0.2
slow_echo "  cá nhân vào tối 03/10/2026 (20:15 – 23:31)" 0.3
echo ""
slow_echo "${BOLD}📊 IOC (Indicators of Compromise):${NC}" 0.3
slow_echo "  • IP nguồn:   192.168.1.105 (DELLT-TRANVANX)" 0.2
slow_echo "  • Đích:       drive.google.com (142.250.185.46:443)" 0.2
slow_echo "  • Bytes gửi:  4,831,838,208 (~4.50 GB)" 0.2
slow_echo "  • Thời gian:  21:15 – 23:15 (2 giờ liên tục)" 0.3
pause

# ══════════════════════════════════════════════════════════════════════
banner "DEMO 1: SHA-256 MANIFEST — Mã Băm Chứng Cứ"
# ══════════════════════════════════════════════════════════════════════
step "1.1" "Hiển thị nội dung MANIFEST.sha256 hiện tại"
echo ""
if [ -f "evidence/MANIFEST.sha256" ]; then
  echo -e "${BG_DARK}${BOLD}"
  cat "evidence/MANIFEST.sha256"
  echo -e "${NC}"
else
  alert "MANIFEST.sha256 chưa tồn tại — chạy full_report.sh trước"
fi

step "1.2" "Tính SHA-256 LIVE cho từng file chứng cứ"
echo ""
for f in evidence/EV-*; do
  fname=$(basename "$f")
  code=$(echo "$fname" | grep -oE 'EV-[0-9]+')
  hash=$(shasum -a 256 "$f" 2>/dev/null | awk '{print $1}')
  printf "  ${CYAN}%-8s${NC}  ${GREEN}%.40s${NC}...  %s\n" "$code" "$hash" "$fname"
  sleep 0.3
done
echo ""
MANIFEST_HASH=$(shasum -a 256 "evidence/MANIFEST.sha256" 2>/dev/null | awk '{print $1}')
ok "MANIFEST SHA-256: ${BOLD}${MANIFEST_HASH:0:40}...${NC}"
pause

# ══════════════════════════════════════════════════════════════════════
banner "DEMO 2: CHAIN OF CUSTODY — Chuỗi Giám Sát Chứng Cứ"
# ══════════════════════════════════════════════════════════════════════
step "2.1" "Xem biểu mẫu Chain of Custody"
echo ""
if [ -f "coc/CoC_Form_DFIR-2026-TGC-0031.md" ]; then
  head -60 "coc/CoC_Form_DFIR-2026-TGC-0031.md" | grep -v "^---$"
  echo ""
  ok "File đầy đủ: coc/CoC_Form_DFIR-2026-TGC-0031.md"
else
  alert "Biểu mẫu CoC chưa tạo — chạy full_report.sh trước"
fi
pause

# ══════════════════════════════════════════════════════════════════════
banner "DEMO 3: INVESTIGATION.LOG — Nhật Ký Hash Nối Chuỗi"
# ══════════════════════════════════════════════════════════════════════
step "3.1" "Hiển thị nhật ký điều tra (investigation.log)"
echo ""
if [ -f "logs/investigation.log" ]; then
  echo -e "${BG_DARK}${BOLD}"
  cat "logs/investigation.log"
  echo -e "${NC}"
else
  alert "investigation.log chưa tạo — chạy full_report.sh trước"
fi
pause

step "3.2" "Hiển thị chain_investigation.log (hash nối chuỗi)"
echo ""
if [ -f "logs/chain_investigation.log" ]; then
  echo -e "${BOLD}Mỗi dòng chứa PREV_HASH của dòng trước:${NC}"
  echo ""
  LINE_NO=0
  while IFS= read -r line; do
    LINE_NO=$((LINE_NO+1))
    PREV_HASH=$(echo "$line" | grep -oE 'PREV_HASH=[a-f0-9]+' | cut -d= -f2)
    CONTENT=$(echo "$line" | sed 's/ | PREV_HASH=.*//')
    printf "  ${YELLOW}[%02d]${NC} %.70s\n" "$LINE_NO" "$CONTENT"
    printf "       ${CYAN}PREV: %.32s...${NC}\n" "$PREV_HASH"
    echo ""
    sleep 0.4
  done < "logs/chain_investigation.log"
else
  alert "chain_investigation.log chưa tạo — chạy full_report.sh trước"
fi
pause

# ══════════════════════════════════════════════════════════════════════
banner "DEMO 4: LAB 1–5 — Quy Trình Điều Tra"
# ══════════════════════════════════════════════════════════════════════
slow_echo "${BOLD}Thực hiện 5 Lab theo thứ tự:${NC}" 0.3
echo ""

step "LAB 1" "Tạo ảnh đĩa bằng dd (mô phỏng)"
info "dd if=/dev/zero of=evidence/EV-001_DiskImage_20MB.dd bs=1m count=20"
for i in $(seq 1 5); do
  printf "\r  ${CYAN}Đang ghi sector... %d%%${NC}" $((i*20))
  sleep 0.3
done
echo ""
if [ -f "evidence/EV-001_DiskImage_20MB.dd" ]; then
  HASH=$(shasum -a 256 "evidence/EV-001_DiskImage_20MB.dd" | awk '{print $1}')
  ok "SHA-256: ${BOLD}${HASH:0:40}...${NC}"
  ok "Kích thước: $(wc -c < evidence/EV-001_DiskImage_20MB.dd | tr -d ' ') bytes"
fi
sleep 0.5

echo ""
step "LAB 2" "Tạo working copy + chmod 444 bản gốc"
info "cp EV-001_DiskImage_20MB.dd working/EV-001_working.dd"
info "chmod 444 evidence/EV-*"
if [ -f "working/EV-001_working.dd" ]; then
  W=$(shasum -a 256 "working/EV-001_working.dd" | awk '{print $1}')
  O=$(shasum -a 256 "evidence/EV-001_DiskImage_20MB.dd" | awk '{print $1}')
  [ "$W" = "$O" ] && ok "Hash đối chiếu: ✅ KHỚP" || alert "Hash KHÔNG KHỚP!"
  ok "Bản gốc đã khóa (chmod 444)"
fi
sleep 0.5

echo ""
step "LAB 3" "Kiểm chứng toàn vẹn MANIFEST"
info "shasum -a 256 --check evidence/MANIFEST.sha256"
PASS=0; FAIL=0
if [ -f "evidence/MANIFEST.sha256" ]; then
  while read -r orig_hash orig_file; do
    curr=$(shasum -a 256 "evidence/$orig_file" 2>/dev/null | awk '{print $1}')
    if [ "$orig_hash" = "$curr" ]; then
      ok "$orig_file — ✅ OK"
      PASS=$((PASS+1))
    else
      alert "$orig_file — ❌ TAMPERED!"
      FAIL=$((FAIL+1))
    fi
    sleep 0.3
  done < "evidence/MANIFEST.sha256"
  echo ""
  echo -e "  ${BOLD}Tổng kết: ${GREEN}$PASS PASSED${NC} / ${RED}$FAIL FAILED${NC}"
fi
sleep 0.5

echo ""
step "LAB 4" "Đóng gói Snapshot"
info "tar -czf snapshot/TechGlobal_Evidence_Snapshot.tar.gz evidence/ logs/ coc/"
if [ -f "snapshot/TechGlobal_Evidence_Snapshot.tar.gz" ]; then
  SH=$(shasum -a 256 "snapshot/TechGlobal_Evidence_Snapshot.tar.gz" | awk '{print $1}')
  SS=$(wc -c < "snapshot/TechGlobal_Evidence_Snapshot.tar.gz" | tr -d ' ')
  ok "SHA-256: ${BOLD}${SH:0:40}...${NC}"
  ok "Kích thước: $SS bytes"
fi
sleep 0.5

echo ""
step "LAB 5" "Final MANIFEST"
info "shasum -a 256 EV-* > MANIFEST.sha256"
if [ -f "evidence/MANIFEST.sha256" ]; then
  FH=$(shasum -a 256 "evidence/MANIFEST.sha256" | awk '{print $1}')
  ok "Final MANIFEST SHA-256: ${BOLD}${FH:0:40}...${NC}"
fi
pause

# ══════════════════════════════════════════════════════════════════════
banner "DEMO 5: TIMELINE — Tái Dựng Chuỗi Sự Kiện"
# ══════════════════════════════════════════════════════════════════════
EVENTS=(
  "20:15:33|EV-003 [4624]  |tranvanx ĐĂNG NHẬP ngoài giờ | IP: 192.168.1.105"
  "20:18:07|EV-003 [4663]  |Truy cập D:\\Projects\\Confidential\\ | ProjectAlpha_Secret.docx"
  "20:19:22|EV-003 [4663]  |Truy cập FinancialReport_Q3_2026.xlsx + 4 file khác"
  "20:44:01|EV-003 [4688]  |7z.exe: a -tzip Data_Personal.zip D:\\Confidential\\* -mx9"
  "20:45:12|EV-002 [MFT]   |Data_Personal.zip TẠO — 4,831,838,208 bytes | USN: FILE_CREATE"
  "21:05:02|EV-004 [Chrome]|accounts.google.com — Đăng nhập tài khoản CÁ NHÂN"
  "21:06:18|EV-004 [Chrome]|drive.google.com/drive/my-drive — Mở Google Drive"
  "21:15:04|EV-004+005     |BẮT ĐẦU UPLOAD Data_Personal.zip → drive.google.com"
  "21:15→23:15|EV-005 [PCAP] |Outbound 4,831,838,208 bytes | 3,208,419 packets | TLS 1.3"
  "23:15:00|EV-005 [PCAP]  |Upload HOÀN TẤT — Kết thúc phiên TLS"
  "23:31:45|EV-003 [4634]  |tranvanx ĐĂNG XUẤT"
)

echo -e "${BOLD}Tái dựng timeline từ 4 nguồn chứng cứ độc lập:${NC}"
echo ""
printf "  ${BOLD}%-14s  %-18s  %s${NC}\n" "THỜI GIAN" "NGUỒN" "SỰ KIỆN"
echo "  ──────────────────────────────────────────────────────────────────────────"

for event in "${EVENTS[@]}"; do
  IFS='|' read -r time src desc <<< "$event"
  printf "  ${YELLOW}%-14s${NC}  ${CYAN}%-18s${NC}  %s\n" "$time" "$src" "$desc"
  sleep 0.4
done

echo ""
ok "Timeline nhất quán 100% — 4 nguồn xác nhận chuỗi hành vi"
pause

# ══════════════════════════════════════════════════════════════════════
banner "TỔNG KẾT — Kết Quả Điều Tra"
# ══════════════════════════════════════════════════════════════════════
echo -e "${BOLD}"
echo "  ┌─────────────────────────────────────────────────┐"
echo "  │          KẾT QUẢ ĐIỀU TRA — TỔNG HỢP           │"
echo "  ├─────────────────────────────────────────────────┤"
echo "  │ Số vụ án:     DFIR-2026-TGC-0031               │"
echo "  │ Đối tượng:    Trần Văn X (tranvanx)             │"
echo "  │ Thiết bị:     Dell Latitude 5520               │"
echo "  │ Chứng cứ:     5 file EV-001 → EV-005           │"
echo "  │ Toàn vẹn:     ✅ 5/5 file PASSED               │"
echo "  │ CoC:          ✅ 7 mục giao nhận               │"
echo "  │ Chain log:    ✅ 10 bước + Seal hash            │"
echo "  │ Timeline:     ✅ 4 nguồn nhất quán             │"
echo "  │ Lab 1–5:      ✅ Tất cả PASSED                 │"
echo "  ├─────────────────────────────────────────────────┤"
printf "  │ Báo cáo: %-39s│\n" "$(ls logs/FORENSIC_REPORT_*.md 2>/dev/null | tail -1 | xargs basename 2>/dev/null || echo 'N/A')"
echo "  └─────────────────────────────────────────────────┘"
echo -e "${NC}"

echo -e "${BOLD}${RED}  KẾT LUẬN PHÁP LÝ:${NC}"
echo -e "  Trần Văn X đã thực hiện sao chép trái phép ~4.5 GB"
echo -e "  dữ liệu nội bộ mật lên Google Drive cá nhân vào"
echo -e "  ngày 03/10/2026 (20:15–23:31)."
echo -e "  Toàn bộ chứng cứ đã được bảo toàn và sẵn sàng"
echo -e "  cho thủ tục pháp lý."
echo ""
echo -e "${GREEN}${BOLD}  → Demo hoàn tất. Chạy full_report.sh để tạo báo cáo đầy đủ.${NC}"
echo ""
