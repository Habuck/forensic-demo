#!/bin/bash
# =====================================================================
# SCRIPT TỰ ĐỘNG HÓA LAB 1 - 5: DIGITAL FORENSICS (TECHGLOBAL CORP)
# Đối tượng điều tra: Trần Văn X (tranvanx) | Thiết bị: Laptop Dell Latitude
#
# [GIẢNG ĐƯỜNG] Entry point thống nhất (EV-001 = tailieumat.docx + canary):
#   ./fim_quantum_trap.sh
# Script này giữ schema EV cũ (ảnh đĩa/MFT/Chrome/PCAP) — đừng trộn số EV trên lớp.
# =====================================================================

set -e

# Đổi về thư mục forensic_co_ban/ (tách khỏi engine fim_quantum_trap.sh)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[+] 1. Khởi tạo cấu trúc thư mục forensic_demo..."
mkdir -p evidence working logs snapshot

echo "[+] 2. Lab 1: Tạo ảnh đĩa mẫu EV-001 (20 MB) bằng dd..."
dd if=/dev/zero of=evidence/EV-001_DiskImage_20MB.dd bs=1m count=20 status=progress

echo "[+] 3. Tạo các tệp mô phỏng chứng cứ (EV-002 đến EV-005)..."
echo "NTFS MFT & USN Journal data" > evidence/EV-002_NTFS_MFT_UsnJrnl.bin
echo "Windows Security Log - Event ID 4624/4634" > evidence/EV-003_Windows_Security.evtx
echo "Chrome History - Google Drive Upload SQLite" > evidence/EV-004_Chrome_History.sqlite
echo "PCAP Outbound traffic ~4.5GB to drive.google.com" > evidence/EV-005_Outbound_Drive.pcap

echo "[+] 4. Tính toán mã băm SHA-256 gốc vào MANIFEST.sha256..."
cd evidence
shasum -a 256 EV-* > MANIFEST.sha256
echo "=== NỘI DUNG MANIFEST.sha256 ==="
cat MANIFEST.sha256
cd ..

echo "[+] 5. Lab 2: Tạo bản sao working_copy và khóa bảo vệ bản gốc (chmod 444)..."
cp evidence/EV-001_DiskImage_20MB.dd working/EV-001_working.dd
chmod 444 evidence/EV-*
echo "Đã khóa quyền ghi (Read-Only) thư mục evidence/"

echo "[+] 6. Lab 3: Kiểm chứng tính toàn vẹn và phát hiện thay đổi chứng cứ..."
echo "--> Kiểm tra toàn bộ kho chứng cứ qua manifest:"
cd evidence
while read -r hash file; do
  calc=$(shasum -a 256 "$file" | awk '{print $1}')
  if [ "$hash" = "$calc" ]; then
    echo "  [OK] $file khớp mã băm SHA-256."
  else
    echo "  [FAIL] $file đã bị thay đổi!"
  fi
done < MANIFEST.sha256
cd ..

echo "[+] 7. Lab 4: Khởi tạo nhật ký điều tra băm nối chuỗi (investigation.log)..."
cat << 'EOF' > logs/investigation.log
2026-10-04 08:15:00 | SOC_Analyst | Tiep nhan canh bao outbound 4.5GB tu 192.168.1.105 toi drive.google.com (21:15-23:15 03/10/2026) va trich xuat EV-005 | PREV_HASH=0000000000000000000000000000000000000000000000000000000000000000
2026-10-04 08:40:00 | DFIR_Lead | Thu giu Laptop Dell Latitude cua user tranvanx, ngat ket noi mang va gan thiet bi Write-Blocker | PREV_HASH=d4ae8882f3d883528a466264cd3510bdae78385a91785ccf7d3e6237a0f862cf
2026-10-04 09:00:00 | Preservation_Tech | Chay Lab 1 dung dd tao anh dia EV-001_DiskImage_20MB.dd va ghi nhan ma bam SHA-256 goc | PREV_HASH=00097f9c58fe1aad9ee94d6840574957a6473a0174629580737084f692221bbd
2026-10-04 09:20:00 | Preservation_Tech | Trich xuat artifacts EV-002 (NTFS), EV-003 (EventLog), EV-004 (Chrome SQLite) tu may tranvanx | PREV_HASH=cb9a4b659a55eb80e278e60499553f34c9b9aaf4b8b9f53b6c2ae1ab542fc12a
2026-10-04 09:45:00 | Preservation_Tech | Chay Lab 2 tao ban sao working_copy, doi chieu SHA-256 trung khop va chmod 444 khoa ban goc | PREV_HASH=924338b264a4e994c00ca627a0bbcabbba4ce27ae9bd0eca50716ab26959e958
2026-10-04 16:00:00 | Preservation_Tech | Chay Lab 5 dong goi tar snapshot toan bo kho chung cu va kiem tra MANIFEST.sha256 | PREV_HASH=1ed76e031c5243696edbe2d19a7a1ff88dabbc5a0713fc56959e0a7c058608c4
EOF

echo "[+] 8. Lab 5: Đóng gói Snapshot toàn cục..."
tar -czf snapshot/TechGlobal_Evidence_Snapshot.tar.gz evidence/ logs/investigation.log
shasum -a 256 snapshot/TechGlobal_Evidence_Snapshot.tar.gz > snapshot/Snapshot.sha256

echo "====================================================================="
echo " HOÀN TẤT TOÀN BỘ PROJECT FORENSICS CHO TRẦN VĂN X!"
echo " Các đầu ra quan trọng:"
echo "   - evidence/MANIFEST.sha256"
echo "   - logs/investigation.log"
echo "   - snapshot/TechGlobal_Evidence_Snapshot.tar.gz"
echo "====================================================================="
