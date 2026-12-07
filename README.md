# Forensic demo — DFIR-2026-TGC-0031

Demo điều tra số vụ rò rỉ dữ liệu nội bộ tại TechGlobal. Đối tượng mô phỏng là Trần Văn X (`tranvanx`), máy `192.168.1.105`, tối 03/10/2026: đăng nhập ngoài giờ, đọc tài liệu mật, nén, rồi upload khoảng 4,5 GB lên Google Drive.

Repo giữ mã nguồn và kết quả lab (hash, nhật ký, tang vật mô phỏng). File Word và báo cáo viết không nằm trên GitHub.

## Làm gì

| Phần | Việc |
|------|------|
| FIM | So SHA-256 của tang vật với `MANIFEST.sha256`. Lệch là file đã bị sửa. |
| Canary | Giấu chuỗi định danh bằng ký tự Unicode không thấy trong file Word. Xóa chữ trên bìa vẫn đọc lại được. |
| Hamming | Đếm số bit đổi giữa hai mã băm để thấy một sửa nhỏ làm hash đổi mạnh. |
| Hash-chain | Mỗi dòng nhật ký móc vào hash dòng trước. Sửa một dòng là chuỗi gãy. |
| Mạng | Đọc log outbound và tính throughput, entropy, beacon cho phiên upload Drive. |

Engine là `fim_quantum_trap.sh`. Lab cơ bản (ảnh đĩa, manifest, khóa bản gốc, đối chiếu, snapshot) nằm trong `forensic_co_ban/`.

## Chạy

Cần macOS, `python3`, `shasum`, `zip`. Đặt một file `.docx` cạnh script, hoặc bỏ vào `inbox/`.

```bash
chmod +x demo.sh fim_quantum_trap.sh
./demo.sh
```

Các cách khác:

```bash
./demo.sh /duong/dan/file.docx
./demo.sh --user alice --ip 10.0.0.8 hopdong.docx
./demo.sh --menu
```

Trên menu: `1` khởi tạo lab, `3` quét toàn vẹn, `4` giám sát liên tục, `6` khôi phục snapshot, `7` phân tích mạng, `0` thoát.

Demo một lần bấm mở file Word. Xóa tên và IP trên trang bìa rồi lưu (Cmd+S). Terminal báo hash lệch, giải canary, và cảnh báo upload.

Lab cơ bản, không mở Word:

```bash
./run_lab.sh
./demo_live.sh
```

`./full_report.sh` viết báo cáo Markdown vào `forensic_co_ban/logs/` trên máy local.

## Kết quả có trong repo

- `forensic_co_ban/evidence/` — tang vật mô phỏng và `MANIFEST.sha256`
- `forensic_co_ban/logs/investigation.log`, `chain_investigation.log` — nhật ký nối chuỗi
- `forensic_co_ban/coc/` — chain of custody
- `forensic_co_ban/snapshot/` — gói snapshot và hash
- `logs/LOG_TONG_HOP_DFIR-2026-TGC-0031.log` — log gộp vụ án

Chạy `./demo.sh` tạo lại thư mục `HoSoPhapY/` trên máy (không commit).

iMessage là tùy chọn: copy `imessage.local.example` thành `imessage.local` rồi đặt `TO=`. File đó không được đưa lên git.
