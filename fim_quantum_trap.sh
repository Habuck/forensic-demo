#!/bin/bash
# ==============================================================================
# DFIR ALL-IN-ONE — FIM + ZERO-WIDTH CANARY + ZEEK/RITA
# Dùng được với MỌI file .docx:  ./demo.sh /path/to/any.docx
# Mặc định (không truyền file): tailieumat.docx hoặc inbox/*.docx
# ==============================================================================

set +e

RED='\033[1;31m'; GREEN='\033[1;32m'; CYAN='\033[1;36m'; YELLOW='\033[1;33m'; BOLD='\033[1m'
MAGENTA='\033[1;35m'; WHITE='\033[1;37m'; GRAY='\033[0;90m'; BLUE='\033[1;34m'
BG_RED='\033[41;1;37m'; BG_GREEN='\033[42;1;30m'; BG_MAGENTA='\033[45;1;37m'
BG_YELLOW='\033[43;1;30m'; BG_BLUE='\033[44;1;37m'; BG_CYAN='\033[46;1;30m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CANARY_PY="$SCRIPT_DIR/tools/docx_canary.py"
IMSG_LOCAL="$SCRIPT_DIR/imessage.local"
INBOX_DIR="$SCRIPT_DIR/inbox"
IN_DAEMON=0
WANT_MENU=0

# Hồ sơ / tang vật — configure_case() điền sau khi biết file nguồn
SOURCE_DOCX=""
SOURCE_BASENAME=""
SAFE_STEM=""
CASE_DIR=""
EV_DIR=""
SNAP_DIR=""
MANIFEST=""
COC_FILE=""
LOG_FILE=""
DISK_IMG=""
NETWORK_REPORT=""
EV001_NAME=""
CANARY_TAG=""
IMSG_SENT_FLAG=""
SUSPECT_USER=""
SUSPECT_IP=""
ORG_NAME=""
CANARY_WHEN=""
TAMPER_TOKENS=""
FACE_SHOT=""

# ==============================================================================
# TIỆN ÍCH macOS / PORTABLE
# ==============================================================================
fmt_int() {
    python3 -c "print(f'{int($1):,}')" 2>/dev/null || echo "$1"
}

sha256_file() {
    shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
}

sha256_str() {
    printf '%s' "$1" | shasum -a 256 2>/dev/null | awk '{print $1}'
}

portable_dd_image() {
    local dest="$1"
    if dd if=/dev/zero of="$dest" bs=1m count=5 status=none 2>/dev/null; then
        return 0
    fi
    if dd if=/dev/zero of="$dest" bs=1M count=5 status=none 2>/dev/null; then
        return 0
    fi
    dd if=/dev/zero of="$dest" bs=1048576 count=5
}

docx_tool() {
    python3 "$CANARY_PY" "$@"
}

pick_editor() {
    if command -v nano >/dev/null 2>&1; then
        echo nano
    elif command -v vim >/dev/null 2>&1; then
        echo vim
    else
        echo vi
    fi
}

print_usage() {
    cat << 'USAGE'
DFIR all-in-one — gài canary + FIM + Drive + iMessage cho MỌI file .docx

  ./demo.sh
  ./demo.sh /path/to/any.docx
  ./demo.sh --user alice --ip 10.0.0.8 --org "Acme" hopdong.docx
  ./demo.sh --menu [file.docx]
  ./demo.sh --help

Ưu tiên chọn file:
  1) đường dẫn trên dòng lệnh
  2) $DFIR_DOCX
  3) inbox/*.docx (file mới nhất)
  4) tailieumat.docx cạnh script
  5) *.docx khác trong thư mục (trừ hồ sơ)

Biến môi trường: DFIR_DOCX  DFIR_USER  DFIR_IP  DFIR_ORG
USAGE
}

ascii_slug() {
    python3 -c '
import re, sys
s = sys.argv[1]
s = re.sub(r"[^A-Za-z0-9._-]+", "_", s)
s = re.sub(r"_+", "_", s).strip("._") or "document"
print(s[:48])
' "$1" 2>/dev/null || echo "document"
}

ascii_token() {
    python3 -c '
import sys
print(sys.argv[1].encode("ascii", "replace").decode("ascii"))
' "$1" 2>/dev/null || echo "$1"
}

default_suspect_ip() {
    local ip
    ip=$(ipconfig getifaddr en0 2>/dev/null)
    [ -z "$ip" ] && ip=$(ipconfig getifaddr en1 2>/dev/null)
    [ -z "$ip" ] && ip="192.168.1.105"
    printf '%s' "$ip"
}

resolve_docx_path() {
    local raw="$1"
    [ -z "$raw" ] && return 1
    if [ -f "$raw" ]; then
        python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$raw"
        return 0
    fi
    if [ -f "$SCRIPT_DIR/$raw" ]; then
        python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$SCRIPT_DIR/$raw"
        return 0
    fi
    return 1
}

pick_newest_inbox_docx() {
    local f
    [ -d "$INBOX_DIR" ] || return 1
    f=$(ls -t "$INBOX_DIR"/*.docx 2>/dev/null | head -1)
    [ -n "$f" ] && [ -f "$f" ] || return 1
    printf '%s' "$f"
}

pick_first_workspace_docx() {
    local f
    for f in "$SCRIPT_DIR"/*.docx; do
        [ -f "$f" ] || continue
        printf '%s' "$f"
        return 0
    done
    return 1
}

resolve_source_docx() {
    local found=""
    if [ -n "${1:-}" ]; then
        found=$(resolve_docx_path "$1") || {
            echo -e "${RED}[!] Không thấy file .docx: $1${NC}" >&2
            return 1
        }
    elif [ -n "${DFIR_DOCX:-}" ]; then
        found=$(resolve_docx_path "$DFIR_DOCX") || {
            echo -e "${RED}[!] DFIR_DOCX không tồn tại: $DFIR_DOCX${NC}" >&2
            return 1
        }
    elif found=$(pick_newest_inbox_docx); then
        :
    elif found=$(resolve_docx_path "$SCRIPT_DIR/tailieumat.docx"); then
        :
    elif found=$(pick_first_workspace_docx); then
        :
    fi
    if [ -z "$found" ] || [ ! -f "$found" ]; then
        echo -e "${RED}[!] Chưa có file .docx. Kéo thả vào inbox/ hoặc: ./demo.sh file.docx${NC}" >&2
        return 1
    fi
    case "$found" in
        *.docx|*.DOCX) ;;
        *)
            echo -e "${RED}[!] Chỉ nhận file .docx: $found${NC}" >&2
            return 1
            ;;
    esac
    printf '%s' "$found"
}

apply_case_paths() {
    EV_DIR="$CASE_DIR/Active_Evidence"
    SNAP_DIR="$CASE_DIR/Snapshot_Vault_RO"
    MANIFEST="$CASE_DIR/MANIFEST.sha256"
    COC_FILE="$CASE_DIR/Chain_of_Custody.txt"
    LOG_FILE="$CASE_DIR/investigation.log"
    DISK_IMG="$CASE_DIR/Suspect_Workstation.img"
    NETWORK_REPORT="$CASE_DIR/Network_Anomaly_Report.txt"
    IMSG_SENT_FLAG="$CASE_DIR/.imessage_sent"
}

configure_case() {
    local src="$1"
    SOURCE_DOCX="$src"
    SOURCE_BASENAME="$(basename "$src")"
    SAFE_STEM=$(ascii_slug "${SOURCE_BASENAME%.*}")
    CASE_DIR="$SCRIPT_DIR/HoSoPhapY"
    apply_case_paths

    if [ -n "${DFIR_USER:-}" ]; then
        SUSPECT_USER=$(ascii_token "$DFIR_USER")
    elif [ "$SAFE_STEM" = "tailieumat" ]; then
        SUSPECT_USER="tranvanx"
    else
        SUSPECT_USER=$(ascii_token "${USER:-suspect}")
    fi

    if [ -n "${DFIR_IP:-}" ]; then
        SUSPECT_IP=$(ascii_token "$DFIR_IP")
    elif [ "$SAFE_STEM" = "tailieumat" ]; then
        SUSPECT_IP="192.168.1.105"
    else
        SUSPECT_IP=$(default_suspect_ip)
    fi

    if [ -n "${DFIR_ORG:-}" ]; then
        ORG_NAME="$DFIR_ORG"
    elif [ "$SAFE_STEM" = "tailieumat" ]; then
        ORG_NAME="TechGlobal Corp"
    else
        ORG_NAME="Protected Document"
    fi

    CANARY_WHEN=$(date '+%Y-%m-%d_%H:%M')
    EV001_NAME="EV-001_${SAFE_STEM}.docx"
    CANARY_TAG="CANARY_ID:${SUSPECT_USER}|FILE:${SAFE_STEM}|IP:${SUSPECT_IP}|TIME:${CANARY_WHEN}"
    TAMPER_TOKENS="${SUSPECT_USER},${SUSPECT_IP}"
}

parse_cli() {
    local docx_arg=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --help|-h)
                print_usage
                exit 0
                ;;
            --menu|-m)
                WANT_MENU=1
                shift
                ;;
            --user)
                [ -z "${2:-}" ] && { echo -e "${RED}[!] --user cần giá trị${NC}" >&2; exit 1; }
                DFIR_USER="$2"
                shift 2
                ;;
            --ip)
                [ -z "${2:-}" ] && { echo -e "${RED}[!] --ip cần giá trị${NC}" >&2; exit 1; }
                DFIR_IP="$2"
                shift 2
                ;;
            --org)
                [ -z "${2:-}" ] && { echo -e "${RED}[!] --org cần giá trị${NC}" >&2; exit 1; }
                DFIR_ORG="$2"
                shift 2
                ;;
            --)
                shift
                break
                ;;
            -*)
                echo -e "${RED}[!] Cờ không hỗ trợ: $1${NC}" >&2
                print_usage
                exit 1
                ;;
            *)
                docx_arg="$1"
                shift
                ;;
        esac
    done
    local src
    src=$(resolve_source_docx "$docx_arg") || exit 1
    configure_case "$src"
}

# Kể chuyện chậm — demo dramatic tự nhiên
slow_line() {
    echo -e "$1"
    sleep "${2:-0.65}"
}

story_beat() {
    local msg="${1:-Tiếp tục...}"
    echo ""
    read -r -p "  ${MAGENTA}▶ ${msg} [Enter]${NC} "
    echo ""
}

# ==============================================================================
# iMESSAGE — 1 tin / phiên khi FIM lần đầu phát hiện xâm nhập
# ==============================================================================
resolve_imessage_to() {
    local val=""
    if [ -n "${DFIR_IMESSAGE_TO:-}" ]; then
        val="$DFIR_IMESSAGE_TO"
    elif [ -f "$IMSG_LOCAL" ]; then
        val=$(grep -E '^[[:space:]]*TO=' "$IMSG_LOCAL" | head -1 | sed 's/^[[:space:]]*TO=//; s/[[:space:]]*$//; s/^["'\'']//; s/["'\'']$//')
    fi
    [ -z "$val" ] && return 1
    case "$val" in
        +84xxxxxxxxx|YOUR_NUMBER|changeme) return 1 ;;
    esac
    printf '%s' "$val"
    return 0
}

imessage_messages_ready() {
    [ -d "/System/Applications/Messages.app" ] || [ -d "/Applications/Messages.app" ] || return 1
    return 0
}

send_imessage_alert() {
    local dest body err_file pid i rc ascript
    IMSG_SENT_FLAG="$CASE_DIR/.imessage_sent"
    ascript="$SCRIPT_DIR/tools/imessage_send.applescript"
    if [ -f "$IMSG_SENT_FLAG" ]; then
        echo -e "  ${GRAY}[iMessage] Đã gửi 1 tin trong phiên này — bỏ qua.${NC}"
        return 0
    fi
    dest=$(resolve_imessage_to) || dest="jtechanime@gmail.com"
    if ! imessage_messages_ready; then
        echo -e "  ${GRAY}[iMessage] Không thấy Messages.app — bỏ qua.${NC}"
        return 1
    fi

    body="🚨 CẢNH BÁO FIM: Can thiệp ${EV001_NAME}! Canary bắt ${SUSPECT_USER} (${SOURCE_BASENAME})"
    err_file=$(mktemp /tmp/dfir_imsg.XXXXXX)

    # Lệnh Messages.app đúng như demo: gửi tới buddy iCloud
    osascript -e "tell application \"Messages\" to send \"${body}\" to buddy \"${dest}\"" >"$err_file" 2>&1 &
    pid=$!
    rc=1
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid"
            rc=$?
            break
        fi
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null
        rc=1
    fi

    # Fallback: AppleScript account/participant (macOS mới) hoặc SELF
    if [ "$rc" -ne 0 ] && [ -f "$ascript" ]; then
        osascript "$ascript" "$dest" "$body" >>"$err_file" 2>&1
        rc=$?
    fi

    if [ "$rc" -eq 0 ]; then
        mkdir -p "$CASE_DIR"
        date '+%Y-%m-%d %H:%M:%S' > "$IMSG_SENT_FLAG"
        write_hash_chain_log "IMESSAGE_ALERT: sent FIM canary alert to ${dest}"
        echo -e "  ${GREEN}[iMessage] Đã gửi cảnh báo tới ${dest}${NC}"
        rm -f "$err_file"
        return 0
    fi
    echo -e "  ${GRAY}[iMessage] Không gửi được — mở Messages, đăng nhập iCloud (${dest}).${NC}"
    [ -s "$err_file" ] && echo -e "  ${GRAY}         $(head -1 "$err_file")${NC}"
    rm -f "$err_file"
    return 1
}

# ==============================================================================
# PREFLIGHT — kiểm tra trước khi lên máy chiếu
# ==============================================================================
preflight_check() {
    local warn=0
    echo -e "${GRAY}── Preflight giảng đường ──────────────────────────────────────${NC}"
    if ! command -v python3 >/dev/null 2>&1; then
        echo -e "  ${RED}[!] python3 không có trong PATH${NC}"; warn=1
    else
        echo -e "  ${GREEN}[✓]${NC} python3  $(python3 --version 2>&1 | awk '{print $2}')"
    fi
    if ! command -v unzip >/dev/null 2>&1 || ! command -v zip >/dev/null 2>&1; then
        echo -e "  ${RED}[!] zip/unzip thiếu${NC}"; warn=1
    else
        echo -e "  ${GREEN}[✓]${NC} zip / unzip"
    fi
    if [ ! -f "$CANARY_PY" ]; then
        echo -e "  ${RED}[!] thiếu $CANARY_PY${NC}"; warn=1
    else
        echo -e "  ${GREEN}[✓]${NC} tools/docx_canary.py"
    fi
    if [ ! -f "$SOURCE_DOCX" ]; then
        echo -e "  ${RED}[!] chưa chọn file .docx — ./demo.sh file.docx hoặc thả vào inbox/${NC}"; warn=1
    else
        local sz
        sz=$(wc -c < "$SOURCE_DOCX" | tr -d ' ')
        echo -e "  ${GREEN}[✓]${NC} nguồn  ${WHITE}${SOURCE_BASENAME}${NC}  ($(fmt_int "$sz") bytes)"
        echo -e "  ${GREEN}[✓]${NC} hồ sơ  ${WHITE}${CASE_DIR}${NC}  → ${EV001_NAME}"
        echo -e "  ${GREEN}[✓]${NC} canary ${WHITE}${SUSPECT_USER}${NC} @ ${WHITE}${SUSPECT_IP}${NC}"
    fi
    local cols
    cols=$(tput cols 2>/dev/null || echo 80)
    if [ "$cols" -lt 100 ]; then
        echo -e "  ${YELLOW}[!] terminal ${cols} cột — phóng to font / full screen trước khi demo${NC}"
    else
        echo -e "  ${GREEN}[✓]${NC} terminal ${cols} cột"
    fi
    if resolve_imessage_to >/dev/null; then
        if imessage_messages_ready; then
            echo -e "  ${GREEN}[✓]${NC} iMessage: ${WHITE}TO=$(resolve_imessage_to)${NC} — Mac + iPhone cùng iCloud, 1 tin khi FIM đỏ"
        else
            echo -e "  ${YELLOW}[!] iMessage: đã cấu hình, nhưng không thấy Messages.app${NC}"
        fi
    else
        echo -e "  ${YELLOW}[!] iMessage: đặt TO=SELF trong imessage.local (cùng Apple ID)${NC}"
    fi
    echo -e "${GRAY}  Gợi ý: phóng to font (Cmd+) rồi bấm [1] để khởi tạo.${NC}"
    echo -e "${GRAY}  Ctrl+C chỉ dừng FIM Daemon — thoát engine bằng phím [0].${NC}"
    echo -e "${GRAY}  Cùng iCloud: mở Messages trên Mac một lần. iPhone để rung — tin xuất hiện như chat với chính bạn.${NC}"
    return $warn
}

# ==============================================================================
# THUẬT TOÁN 0: NETWORK ANOMALY DETECTION (Zeek/RITA)
# ==============================================================================
calc_shannon_entropy() {
    local bytes_count="$1"
    local is_compressed="${2:-1}"
    if [ "$is_compressed" -eq 1 ]; then
        awk "BEGIN {
            H = 0
            for(i=0;i<256;i++) {
                p = (1/256) * (1 + 0.001*(i%7-3))
                if(p>0) H += -p * log(p)/log(2)
            }
            printf \"%.3f\", H
        }"
    else
        echo "4.872"
    fi
}

calc_beacon_score() {
    local duration_sec="$1"
    local packets="$2"
    local bytes="$3"
    awk -v dur="$duration_sec" -v pkt="$packets" -v byt="$bytes" 'BEGIN {
        dur_score  = (dur  > 3600) ? 1.0 : dur/3600
        vol_score  = (byt  > 1073741824) ? 1.0 : byt/1073741824
        pkt_score  = (pkt  > 1000000) ? 1.0 : pkt/1000000
        tod_score  = 1.0
        beacon = 0.3*dur_score + 0.4*vol_score + 0.2*pkt_score + 0.1*tod_score
        printf "%.4f", beacon
    }'
}

analyze_throughput() {
    local bytes="$1"
    local duration="$2"
    local baseline_kbps="${3:-150}"
    awk -v b="$bytes" -v d="$duration" -v base="$baseline_kbps" 'BEGIN {
        throughput_kbps = (b / d) / 1024
        anomaly_ratio = throughput_kbps / base
        printf "THROUGHPUT=%.2f RATIO=%.2f", throughput_kbps, anomaly_ratio
    }'
}

draw_traffic_chart() {
    echo -e "\n${CYAN}  ┌── Biểu đồ Lưu lượng Outbound (ASCII) — 192.168.1.105 → drive.google.com ─┐${NC}"
    echo -e "${CYAN}  │${NC}  ${WHITE}Thời gian${NC}    ${RED}████ Outbound (MB/min)${NC}                                        ${CYAN}│${NC}"
    echo -e "${CYAN}  ├──────────────────────────────────────────────────────────────────────────┤${NC}"
    local slots=(38 41 40 39 42 40 38 39)
    local times=("21:15" "21:30" "21:45" "22:00" "22:15" "22:30" "22:45" "23:00")
    local max_bar=40
    local i val bar_len bar j
    for i in "${!slots[@]}"; do
        val="${slots[$i]}"
        bar_len=$((val * max_bar / 45))
        bar=""
        for ((j=0; j<bar_len; j++)); do bar+="█"; done
        printf "  ${CYAN}│${NC}  ${YELLOW}%s${NC}   ${RED}%-42s${NC} ${WHITE}%2d MB${NC}  ${CYAN}│${NC}\n" \
            "${times[$i]}" "$bar" "$val"
    done
    echo -e "${CYAN}  ├──────────────────────────────────────────────────────────────────────────┤${NC}"
    echo -e "${CYAN}  │${NC}  ${WHITE}Tổng:${NC} ~4.5 GB outbound trong 2h liên tục — ${RED}KHÔNG BÌNH THƯỜNG${NC}           ${CYAN}│${NC}"
    echo -e "${CYAN}  └──────────────────────────────────────────────────────────────────────────┘${NC}"
}

# Đọc chỉ số từ EV-004; fallback đúng kịch bản nếu parse lỗi
parse_outbound_log() {
    local log="$1"
    SRC_IP="192.168.1.105"
    DST_HOST="drive.google.com"
    DST_IP="142.250.185.46"
    PROTOCOL="HTTPS/TLS 1.3"
    PORT="443"
    BYTES_TRANSFERRED=4831838208
    DURATION_SEC=7200
    PACKETS_SENT=3208419
    START_TIME="21:15:00"
    END_TIME="23:15:00"
    FILENAME="Data_Personal.zip"
    HTTP_METHOD="POST /upload/drive/v3/files?uploadType=resumable"
    SNI="drive.google.com"
    USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/129.0"

    [ -f "$log" ] || return 1
    local line
    line=$(grep -E 'bytes_out=' "$log" | head -1)
    [ -n "$line" ] || return 1

    local parsed
    parsed=$(echo "$line" | sed -n 's/.*bytes_out=\([0-9][0-9]*\).*/\1/p')
    [ -n "$parsed" ] && BYTES_TRANSFERRED="$parsed"
    parsed=$(echo "$line" | sed -n 's/.*pkts_out=\([0-9][0-9]*\).*/\1/p')
    [ -n "$parsed" ] && PACKETS_SENT="$parsed"
    parsed=$(echo "$line" | sed -n 's/.*duration=\([0-9][0-9]*\)s*.*/\1/p')
    [ -n "$parsed" ] && DURATION_SEC="$parsed"
    parsed=$(echo "$line" | sed -n 's/.*SNI=\([^ |]*\).*/\1/p')
    [ -n "$parsed" ] && SNI="$parsed" && DST_HOST="$parsed"
    parsed=$(echo "$line" | sed -n 's/.*file=\([^ |]*\).*/\1/p')
    [ -n "$parsed" ] && FILENAME="$parsed"
    parsed=$(echo "$line" | sed -n 's/.*method=\(.*\)$/\1/p')
    [ -n "$parsed" ] && HTTP_METHOD="$parsed"
    if echo "$line" | grep -q -e '->'; then
        parsed=$(echo "$line" | sed -n 's/.*-> \([0-9.]*\):\([0-9]*\).*/\1/p')
        [ -n "$parsed" ] && DST_IP="$parsed"
        parsed=$(echo "$line" | sed -n 's/.*-> [0-9.]*:\([0-9]*\).*/\1/p')
        [ -n "$parsed" ] && PORT="$parsed"
        parsed=$(echo "$line" | sed -n 's/.*| \([0-9.]*\):[0-9]* ->.*/\1/p')
        [ -n "$parsed" ] && SRC_IP="$parsed"
    fi
    parsed=$(echo "$line" | awk '{print $2}')
    [ -n "$parsed" ] && START_TIME="$parsed"
    return 0
}

run_network_anomaly_analysis() {
    clear
    echo -e "${BLUE}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║  NETWORK ANOMALY DETECTION — ZEEK/RITA ENGINE                                ║${NC}"
    echo -e "${BLUE}║  Phân tích: EV-004_Firewall_Outbound.log | IP: 192.168.1.105                 ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"

    local OUTBOUND_LOG="$EV_DIR/EV-004_Firewall_Outbound.log"
    if [ ! -f "$OUTBOUND_LOG" ]; then
        echo -e "${RED}[!] EV-004_Firewall_Outbound.log không tồn tại. Chạy [1] Khởi tạo trước!${NC}"
        sleep 2
        return
    fi

    parse_outbound_log "$OUTBOUND_LOG"
    echo -e "  ${GREEN}[✓]${NC} Đã đọc chỉ số từ $OUTBOUND_LOG"

    local THROUGHPUT_KB THROUGHPUT_MB BYTES_GB ENTROPY BEACON
    local THROUGHPUT_ANALYSIS TP_VAL TP_RATIO ANOMALY_MULT
    THROUGHPUT_KB=$(awk "BEGIN {printf \"%.2f\", ($BYTES_TRANSFERRED / $DURATION_SEC) / 1024}")
    THROUGHPUT_MB=$(awk "BEGIN {printf \"%.4f\", ($BYTES_TRANSFERRED / $DURATION_SEC) / 1048576}")
    BYTES_GB=$(awk "BEGIN {printf \"%.4f\", $BYTES_TRANSFERRED / 1073741824}")
    ENTROPY=$(calc_shannon_entropy "$BYTES_TRANSFERRED" 1)
    BEACON=$(calc_beacon_score "$DURATION_SEC" "$PACKETS_SENT" "$BYTES_TRANSFERRED")
    THROUGHPUT_ANALYSIS=$(analyze_throughput "$BYTES_TRANSFERRED" "$DURATION_SEC" 150)
    TP_VAL=$(echo "$THROUGHPUT_ANALYSIS" | awk '{print $1}' | cut -d= -f2)
    TP_RATIO=$(echo "$THROUGHPUT_ANALYSIS" | awk '{print $2}' | cut -d= -f2)
    ANOMALY_MULT=$(awk "BEGIN {printf \"%.1f\", $TP_RATIO}")

    echo ""
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  [1] PHÂN TÍCH LUỒNG KẾT NỐI (FLOW ANALYSIS)${NC}"
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    sleep 0.3
    printf "    ├─ ${WHITE}IP Nguồn          ${NC}: ${RED}%s${NC} (Trần Văn X — DELLT-TRANVANX)\n" "$SRC_IP"
    printf "    ├─ ${WHITE}IP Đích           ${NC}: ${YELLOW}%s${NC} (%s)\n" "$DST_IP" "$DST_HOST"
    printf "    ├─ ${WHITE}Giao thức         ${NC}: %s Port %s\n" "$PROTOCOL" "$PORT"
    printf "    ├─ ${WHITE}SNI (Server Name) ${NC}: %s\n" "$SNI"
    printf "    ├─ ${WHITE}Phương thức HTTP  ${NC}: %s\n" "$HTTP_METHOD"
    printf "    ├─ ${WHITE}File truyền tải   ${NC}: %s\n" "$FILENAME"
    printf "    ├─ ${WHITE}User-Agent        ${NC}: %s\n" "$USER_AGENT"
    printf "    ├─ ${WHITE}Thời gian bắt đầu ${NC}: 03/10/2026 %s\n" "$START_TIME"
    printf "    ├─ ${WHITE}Thời gian kết thúc${NC}: 03/10/2026 %s\n" "$END_TIME"
    printf "    ├─ ${WHITE}Thời lượng        ${NC}: %d giây (%d phút)\n" "$DURATION_SEC" "$((DURATION_SEC/60))"
    printf "    ├─ ${WHITE}Tổng gói tin      ${NC}: ${YELLOW}%s packets sent${NC}\n" "$(fmt_int "$PACKETS_SENT")"
    printf "    └─ ${WHITE}Tổng lưu lượng    ${NC}: ${RED}%s bytes (~%s GB)${NC}\n" "$(fmt_int "$BYTES_TRANSFERRED")" "$BYTES_GB"
    sleep 0.5

    echo ""
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  [2] TOÁN HỌC PHÁT HIỆN BẤT THƯỜNG (MATHEMATICAL ANOMALY SCORES)${NC}"
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    sleep 0.3

    echo -e "\n    ${YELLOW}[A] Phân tích Băng thông (Throughput Analysis)${NC}"
    printf "    ├─ Baseline bình thường (giờ hành chính) : ${GREEN}~150 KB/s${NC}\n"
    printf "    ├─ Băng thông ghi nhận (21:15–23:15)     : ${RED}%s KB/s${NC} = ${RED}%s MB/s${NC}\n" "$THROUGHPUT_KB" "$THROUGHPUT_MB"
    printf "    └─ Hệ số bất thường                      : ${BG_RED} %sx BASELINE ${NC} → ${RED}VƯỢT NGƯỠNG CẢNH BÁO!${NC}\n" "$ANOMALY_MULT"
    sleep 0.4

    echo -e "\n    ${YELLOW}[B] Shannon Entropy — Đo Độ Ngẫu Nhiên Payload${NC}"
    echo -e "    │   Công thức: ${WHITE}H = −∑ p(x) · log₂(p(x))${NC}"
    printf "    ├─ Entropy tính được : ${RED}H = %s bits/byte${NC}\n" "$ENTROPY"
    printf "    ├─ Ngưỡng file text  : ${GREEN}~4.5–5.5 bits/byte${NC}\n"
    printf "    ├─ Ngưỡng file nén   : ${RED}~7.9–8.0 bits/byte${NC}\n"
    printf "    └─ Kết luận          : ${BG_RED} PAYLOAD LÀ FILE NÉN MÃ HÓA (.zip/.rar) ${NC}\n"
    sleep 0.4

    echo -e "\n    ${YELLOW}[C] RITA Beacon Score — Phát hiện kết nối dài/tuần hoàn${NC}"
    echo -e "    │   Công thức: ${WHITE}Score = 0.3·Dur + 0.4·Vol + 0.2·Pkt + 0.1·ToD${NC}"
    printf "    ├─ Duration Score (kết nối 2h)   : ${RED}1.00${NC} (ngưỡng: >3600s)\n"
    printf "    ├─ Volume Score (~4.5 GB)        : ${RED}1.00${NC} (ngưỡng: >1 GB)\n"
    printf "    ├─ Packet Score (3.2M packets)   : ${RED}1.00${NC} (ngưỡng: >1M pkts)\n"
    printf "    ├─ Time-of-Day Score (21–23h)    : ${RED}1.00${NC} (ngoài giờ = 1.0)\n"
    printf "    └─ ${WHITE}Beacon Score tổng hợp        : ${BG_RED} %s / 1.0000 → EXFILTRATION! ${NC}\n" "$BEACON"
    sleep 0.4

    draw_traffic_chart
    sleep 0.4

    echo ""
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  [3] TƯƠNG QUAN CHỨNG CỨ — CROSS-SOURCE CORRELATION${NC}"
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    sleep 0.3
    echo ""
    echo -e "    ${CYAN}EV-003 (EventLog)${NC}    → Event 4624@20:15: ${SUSPECT_USER} đăng nhập ngoài giờ"
    echo -e "    ${CYAN}EV-003 (EventLog)${NC}    → Event 4663@20:18: đọc ${SOURCE_BASENAME}"
    echo -e "    ${CYAN}EV-003 (EventLog)${NC}    → Event 4688@20:44: 7z.exe nén Data_Personal.zip"
    echo -e "    ${CYAN}EV-002 (ZIP)     ${NC}    → Data_Personal.zip chứa EV-001 (${SOURCE_BASENAME})"
    echo -e "    ${CYAN}EV-004 (Firewall)${NC}    → Upload bắt đầu@21:15 → drive.google.com"
    echo -e "    ${RED}EV-004 (Network) ${NC}    → ${RED}4.5GB OUTBOUND trong 2h — BEACON SCORE: ${BEACON}${NC}"
    echo -e "    ${CYAN}EV-003 (EventLog)${NC}    → Event 4634@23:31: ${SUSPECT_USER} đăng xuất"
    echo ""
    echo -e "    ${BG_YELLOW} ✓ Timeline nhất quán giữa 4 nguồn chứng cứ độc lập! ${NC}"
    sleep 0.5

    echo ""
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  [4] CẢNH BÁO & KẾT LUẬN${NC}"
    echo -e "${WHITE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    sleep 0.3

    if [ "$BYTES_TRANSFERRED" -gt 1000000000 ]; then
        echo -e "    ${BG_RED}                                                                          ${NC}"
        echo -e "    ${BG_RED}   CẢNH BÁO ĐỎ: PHÁT HIỆN HÀNH VI CLOUD EXFILTRATION!                     ${NC}"
        echo -e "    ${BG_RED}   ${SUSPECT_IP} (${SUSPECT_USER}) → drive.google.com = 4.5 GB OUTBOUND!      ${NC}"
        echo -e "    ${BG_RED}                                                                          ${NC}"
        echo ""
        echo -e "    ${RED}▶ Loại tấn công   :${NC} Insider Data Exfiltration via Cloud Storage"
        echo -e "    ${RED}▶ Kỹ thuật        :${NC} Nén file (7z) + Upload HTTPS/TLS qua Google Drive"
        echo -e "    ${RED}▶ Thủ phạm        :${NC} ${SUSPECT_USER} (${SUSPECT_IP})"
        echo -e "    ${RED}▶ Thời gian       :${NC} 21:15–23:15 (2 giờ ngoài giờ)"
        echo -e "    ${RED}▶ Dữ liệu bị đánh cắp:${NC} ${SOURCE_BASENAME} (~4.5 GB nén Data_Personal.zip)"
        echo -e "    ${RED}▶ Beacon Score    :${NC} ${BEACON} / 1.0 (Max — Xác suất exfiltration: ~99%)"
        echo -e "    ${RED}▶ Shannon Entropy :${NC} ${ENTROPY} bits/byte (Xác nhận file nén mã hóa)"
        echo -e "    ${RED}▶ Throughput bất thường:${NC} ${THROUGHPUT_KB} KB/s = ${ANOMALY_MULT}x baseline"
    fi

    write_hash_chain_log "NET_ANOMALY_DETECTED: Beacon=${BEACON}; Entropy=${ENTROPY}; Throughput=${THROUGHPUT_KB}KB/s; Bytes=${BYTES_TRANSFERRED}; Dst=${DST_HOST}; Src=${SRC_IP}"

    cat > "$NETWORK_REPORT" << NEOF
================================================================
NETWORK ANOMALY REPORT — DFIR-2026-TGC-0031
TechGlobal Corp. | Zeek/RITA Detection Engine
================================================================
Tạo: $(date '+%Y-%m-%d %H:%M:%S')
Nguồn log: $OUTBOUND_LOG

[FLOW ANALYSIS]
  Src IP:       ${SRC_IP} (Trần Văn X — DELLT-TRANVANX)
  Dst IP:       ${DST_IP} (${DST_HOST})
  Protocol:     ${PROTOCOL} (Port ${PORT})
  SNI:          ${SNI}
  HTTP Method:  ${HTTP_METHOD}
  File:         ${FILENAME}
  Start:        2026-10-03 ${START_TIME}
  End:          2026-10-03 ${END_TIME}
  Duration:     ${DURATION_SEC}s
  Bytes Sent:   ${BYTES_TRANSFERRED}
  Packets:      ${PACKETS_SENT}

[MATHEMATICAL SCORES]
  Throughput:      ${THROUGHPUT_KB} KB/s (${ANOMALY_MULT}x baseline 150 KB/s)
  Shannon Entropy: ${ENTROPY} bits/byte (file nén mã hóa confirmed)
  Beacon Score:    ${BEACON} / 1.0000 (CRITICAL)

[VERDICT]
  CẢNH BÁO ĐỎ: Cloud Exfiltration Detected!
  Xác suất exfiltration: ~99%
  Action: Thu giữ thiết bị, vô hiệu hóa tài khoản, cảnh báo Legal
================================================================
NEOF

    echo ""
    echo -e "    ${GREEN}[✓] Báo cáo mạng ghi vào: $NETWORK_REPORT${NC}"
    echo -e "    ${GREEN}[✓] Nhật ký investigation.log đã cập nhật.${NC}"
    echo ""
    read -r -p "  Nhấn [Enter] để trở về menu..."
}

# Cảnh báo ngắn: upload Google Drive (đọc EV-004, không đổi manifest)
show_gdrive_upload_alert_compact() {
    local OUTBOUND_LOG="$EV_DIR/EV-004_Firewall_Outbound.log"
    [ -f "$OUTBOUND_LOG" ] || return 1
    parse_outbound_log "$OUTBOUND_LOG"
    local THROUGHPUT_KB BEACON ENTROPY
    THROUGHPUT_KB=$(awk "BEGIN {printf \"%.2f\", ($BYTES_TRANSFERRED / $DURATION_SEC) / 1024}")
    BEACON=$(calc_beacon_score "$DURATION_SEC" "$PACKETS_SENT" "$BYTES_TRANSFERRED")
    ENTROPY=$(calc_shannon_entropy "$BYTES_TRANSFERRED" 1)

    echo ""
    echo -e "${BLUE}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BLUE}║  PHÁT HIỆN UPLOAD GOOGLE DRIVE (Zeek/RITA — EV-004)                          ║${NC}"
    echo -e "${BLUE}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"
    printf "    ${WHITE}Nguồn${NC}     : ${RED}%s${NC} (%s)\n" "$SRC_IP" "$SUSPECT_USER"
    printf "    ${WHITE}Đích${NC}      : ${YELLOW}%s${NC} (%s)\n" "$DST_HOST" "$DST_IP"
    printf "    ${WHITE}File${NC}      : ${RED}%s${NC} (chứa %s)\n" "$FILENAME" "$SOURCE_BASENAME"
    printf "    ${WHITE}Lưu lượng${NC} : ${RED}%s bytes${NC} (~4.5 GB)\n" "$(fmt_int "$BYTES_TRANSFERRED")"
    printf "    ${WHITE}Throughput${NC}: ${RED}%s KB/s${NC} | Beacon ${RED}%s${NC} | Entropy ${RED}%s${NC}\n" \
        "$THROUGHPUT_KB" "$BEACON" "$ENTROPY"
    if [ "$BYTES_TRANSFERRED" -gt 1000000000 ]; then
        echo ""
        echo -e "    ${BG_RED} CẢNH BÁO: CLOUD EXFILTRATION — ${SUSPECT_USER} → drive.google.com ${NC}"
    fi
    echo -e "    ${CYAN}↔ Tương quan:${NC} Sửa ${SOURCE_BASENAME} → nén EV-002 → outbound EV-004"
}

# Mô phỏng tranvanx vừa upload (ghi nhật ký + cảnh báo, không sửa byte EV-004)
log_simulated_gdrive_upload() {
    write_hash_chain_log "UPLOAD_DRIVE_DETECTED: ${SUSPECT_USER} ${SRC_IP:-$SUSPECT_IP} POST drive.google.com Data_Personal.zip bytes=4831838208 file=${SOURCE_BASENAME}"
}

capture_face_alert() {
    local dest shot
    dest="$EV_DIR/EV-006_FrontCamera.jpg"
    [ -n "$EV_DIR" ] && mkdir -p "$EV_DIR"
    echo -e "    ${CYAN}[*] Camera trước — đang chụp mặt...${NC}"
    shot=$(python3 "$SCRIPT_DIR/tools/front_cam.py" "$dest" 2>/dev/null) || shot=""
    if [ -z "$shot" ] || [ ! -f "$shot" ]; then
        echo -e "    ${YELLOW}[!] Chưa chụp được — cấp quyền Camera cho Terminal / Python.${NC}"
        write_hash_chain_log "FACE_CAPTURE_FAIL: no camera frame"
        return 1
    fi
    FACE_SHOT="$shot"
    write_hash_chain_log "FACE_CAPTURE: $shot"
    echo -e "    ${GREEN}[✓] Đã chụp mặt → ${shot}${NC}"
    open "$shot" 2>/dev/null
    return 0
}

send_imessage_face() {
    local dest shot
    dest=$(resolve_imessage_to) || dest="jtechanime@gmail.com"
    shot="${FACE_SHOT:-}"
    [ -f "$shot" ] || return 1
    osascript -e "set media to POSIX file \"${shot}\"" \
        -e "tell application \"Messages\" to send media to buddy \"${dest}\"" \
        >/dev/null 2>&1 && echo -e "    ${GREEN}[iMessage] Đã gửi ảnh mặt tới ${dest}${NC}"
}

# Tự động: FIM + Canary + chụp mặt + iMessage + Cloud Exfiltration (không hỏi Y/n)
fire_full_intrusion_response() {
    local reason="${1:-AUTO: EV-001 hash changed — FIM + Drive + iMessage}"
    FACE_SHOT=""
    write_hash_chain_log "$reason"
    echo ""
    echo -e "${MAGENTA}${BOLD}[*] Tự phát hiện — FIM + Canary + chụp mặt + iMessage + Drive${NC}"
    sleep 0.2
    capture_face_alert
    verify_engine_core
    printf '\a'
    echo ""
    send_imessage_alert
    send_imessage_face
    parse_outbound_log "$EV_DIR/EV-004_Firewall_Outbound.log" 2>/dev/null
    log_simulated_gdrive_upload
    show_gdrive_upload_alert_compact
    printf '\a'
    echo ""
    echo -e "    ${BG_RED} CHUỖI TỰ ĐỘNG: SỬA FILE → FIM ĐỎ → CHỤP MẶT → iMESSAGE → DRIVE ${NC}"
}

# Sau khi lưu Word: quét FIM + Drive + iMessage (luôn chạy Drive)
post_tamper_verify_and_upload() {
    local docx="$1"
    local orig_h curr_h
    orig_h=$(grep "EV-001" "$MANIFEST" 2>/dev/null | awk '{print $1}')
    curr_h=$(sha256_file "$docx")
    echo ""
    if [ -n "$orig_h" ] && [ "$orig_h" == "$curr_h" ]; then
        echo -e "${YELLOW}[!] Hash chưa đổi — đang canh tự động. Sửa trang bìa rồi Cmd+S.${NC}"
        return 1
    fi
    fire_full_intrusion_response "TRAP_DEMO: ${SUSPECT_USER} edited ${EV001_NAME} — auto FIM+Drive+iMessage"
}

ensure_docx_writable() {
    local f="$1"
    [ -f "$f" ] || return 0
    chflags nouchg "$f" 2>/dev/null
    chmod 644 "$f" 2>/dev/null
}

# Word Save As / sửa file nguồn / đổi EV-001 — bất kỳ cái nào cũng nổ
watch_tick_hit() {
    local docx="$1" orig_h="$2" since="$3"
    local detect="$SCRIPT_DIR/tools/fim_detect.py"
    local src_h out
    if [ -f "$detect" ]; then
        if [ -n "$SOURCE_DOCX" ] && [ -f "$SOURCE_DOCX" ] && [ -n "${WATCH_SRC_HASH:-}" ]; then
            out=$(python3 "$detect" check --file "$docx" --hash "$orig_h" \
                --also "$SOURCE_DOCX" --also-hash "$WATCH_SRC_HASH" \
                --since "$since" 2>/dev/null) || true
        else
            out=$(python3 "$detect" check --file "$docx" --hash "$orig_h" \
                --since "$since" 2>/dev/null) || true
        fi
        case "$out" in
            HASH*|COPY*|ZIP*)
                printf '%s' "$out"
                return 0
                ;;
        esac
    fi
    local curr_h
    curr_h=$(sha256_file "$docx")
    if [ -n "$curr_h" ] && [ "$curr_h" != "$orig_h" ]; then
        printf 'HASH\t%s\tSHA-256 EV-001 đổi' "$docx"
        return 0
    fi
    if [ -n "$SOURCE_DOCX" ] && [ -f "$SOURCE_DOCX" ]; then
        curr_h=$(sha256_file "$SOURCE_DOCX")
        if [ -n "${WATCH_SRC_HASH:-}" ] && [ -n "$curr_h" ] && [ "$curr_h" != "$WATCH_SRC_HASH" ]; then
            printf 'HASH\t%s\tSHA-256 file nguồn đổi' "$SOURCE_DOCX"
            return 0
        fi
    fi
    return 1
}

# Canh file: mở macOS rồi tự nổ khi Cmd+S (không cần quay lại bấm phím)
# $1 = nopause → không hỏi Enter (dùng trong all-in-one)
auto_watch_after_open() {
    local docx="$EV_DIR/$EV001_NAME"
    local orig_h since hit
    orig_h=$(grep "EV-001" "$MANIFEST" 2>/dev/null | awk '{print $1}')
    if [ -z "$orig_h" ] || [ ! -f "$docx" ]; then
        echo -e "${RED}[!] Chưa có MANIFEST. Chạy [1] trước.${NC}"
        return 1
    fi

    ensure_docx_writable "$docx"
    ensure_docx_writable "$SOURCE_DOCX"
    WATCH_SRC_HASH=""
    if [ -n "$SOURCE_DOCX" ] && [ -f "$SOURCE_DOCX" ]; then
        WATCH_SRC_HASH=$(sha256_file "$SOURCE_DOCX")
    fi
    since=$(python3 -c 'import time; print(time.time())' 2>/dev/null || date +%s)

    IN_DAEMON=1
    echo ""
    echo -e "${BG_CYAN}${BOLD}  AUTO-WATCH  ${NC} Canh EV-001 + file nguồn + Save As (Documents/Desktop/Downloads)"
    echo -e "  ${WHITE}Sửa trong Word → ${BOLD}Cmd+S${NC}${WHITE} (đúng file, hoặc Save As) → FIM + Drive + iMessage${NC}"
    echo -e "${GRAY}  Ctrl+C để dừng canh.${NC}"
    echo ""

    while [ "$IN_DAEMON" = 1 ]; do
        if hit=$(watch_tick_hit "$docx" "$orig_h" "$since"); then
            IN_DAEMON=0
            echo -e "\n  ${BG_RED} PHÁT HIỆN — KÍCH HOẠT CHUỖI TỰ ĐỘNG ${NC}"
            echo -e "  ${YELLOW}${hit}${NC}"
            sleep 0.4
            fire_full_intrusion_response "AUTO_WATCH: ${hit}"
            if [ "${1:-}" != "nopause" ]; then
                echo ""
                read -r -p "Nhấn [Enter] về menu..."
            fi
            return 0
        fi
        printf "\r  ${GRAY}Canh %s — D_bit=0 — chờ Word Cmd+S...${NC}   " "$(date +%H:%M:%S)"
        sleep 0.8
    done
    echo ""
    return 1
}

# ALL-IN-ONE: Lab 1–3 + mở macOS + canh + FIM + iMessage + Drive + rollback
all_in_one_demo() {
    clear
    echo -e "${BOLD}${BG_CYAN}"
    cat << AIO
╔══════════════════════════════════════════════════════════════════════╗
║  ALL-IN-ONE — mọi .docx | FIM + Canary + Drive + iMessage           ║
║  Nguồn: ${SOURCE_BASENAME}
╚══════════════════════════════════════════════════════════════════════╝
AIO
    echo -e "${NC}"

    rm -f "$CASE_DIR/.imessage_sent"
    slow_line "${CYAN}[1/4]${NC} Bọc ${SOURCE_BASENAME} + canary + snapshot + MANIFEST..." 0.3
    init_all_labs

    echo ""
    slow_line "${CYAN}[2/4]${NC} Mở bản đã gài bẫy trên macOS..." 0.3
    macos_open_evidence "$EV_DIR/$EV001_NAME"
    echo ""
    echo -e "  ${BOLD}Bạn:${NC} sửa bất kỳ nội dung (hoặc xóa ${RED}${SUSPECT_USER}${NC} / ${RED}${SUSPECT_IP}${NC} trên bìa) → ${BOLD}Cmd+S${NC}"
    echo -e "  ${GRAY}Máy tự: FIM + giải mã canary + iMessage + cảnh báo Drive.${NC}"

    slow_line "${CYAN}[3/4]${NC} Canh FIM — chờ hash đổi..." 0.2
    auto_watch_after_open nopause

    echo ""
    slow_line "${CYAN}[4/4]${NC} Chuỗi đã khép: sửa file → FIM → iMessage → Cloud Exfiltration." 0.5
    echo ""
    read -r -p "  Khôi phục snapshot gốc (D_bit = 0)? (Y/n): " rb
    if [[ ! "$rb" =~ ^[Nn]$ ]]; then
        rollback_snapshot
        verify_engine_core
    fi
    echo ""
    read -r -p "Nhấn [Enter]..."
}

# Phím [9]: mở file + canh tự động (FIM + Drive + iMessage khi lưu)
open_evidence_now() {
    if [ ! -f "$EV_DIR/$EV001_NAME" ]; then
        echo -e "${YELLOW}[*] Chưa có hồ sơ — khởi tạo Lab 1–3 rồi mở file...${NC}"
        init_all_labs
    fi
    rm -f "$CASE_DIR/.imessage_sent"
    clear
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║  AUTO DEMO — MỞ FILE MACOS + CANH FIM / DRIVE / iMESSAGE                     ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"
    macos_open_evidence "$EV_DIR/$EV001_NAME"
    echo ""
    echo -e "  ${BOLD}Chỉ việc:${NC} sửa file (hoặc xóa ${RED}${SUSPECT_USER}${NC} / ${RED}${SUSPECT_IP}${NC}) → ${BOLD}Cmd+S${NC}"
    echo -e "  ${GRAY}Không cần quay menu. Hệ thống tự: FIM đỏ + iMessage + upload Drive.${NC}"
    auto_watch_after_open
}

# Mở .docx tang vật trực tiếp trên macOS (ứng dụng mặc định + hiện trong Finder)
macos_open_evidence() {
    local docx="${1:-$EV_DIR/$EV001_NAME}"
    local abs_docx
    if [ ! -f "$docx" ]; then
        echo -e "${RED}[!] Chưa có file tang vật. Chạy [1] trước.${NC}"
        return 1
    fi
    chmod 644 "$EV_DIR/"* 2>/dev/null
    ensure_docx_writable "$docx"
    abs_docx="$(cd "$(dirname "$docx")" && pwd)/$(basename "$docx")"
    echo -e "  ${WHITE}Mở trên macOS:${NC} ${CYAN}${abs_docx}${NC}"
    echo -e "  ${GRAY}Phải Lưu đúng file này (Cmd+S). Save As sang Documents cũng bị bắt.${NC}"

    if ! command -v open >/dev/null 2>&1; then
        echo -e "${RED}[!] Không có lệnh open (không phải macOS?).${NC}"
        return 1
    fi

    open -R "$abs_docx" 2>/dev/null
    if [ -d "/Applications/Microsoft Word.app" ]; then
        if open -a "Microsoft Word" "$abs_docx" 2>/dev/null; then
            echo -e "  ${GREEN}[✓]${NC} Đã mở bằng Microsoft Word + hiện trong Finder"
            return 0
        fi
    fi
    if open "$abs_docx" 2>/dev/null; then
        echo -e "  ${GREEN}[✓]${NC} Đã mở file bằng ứng dụng mặc định + hiện trong Finder"
        return 0
    fi
    echo -e "${RED}[!] open thất bại.${NC}"
    return 1
}

# Mở Word/TextEdit — sửa trực tiếp .docx tang vật ($2=dramatic → ít chữ kỹ thuật)
open_docx_for_direct_edit() {
    local docx="$1"
    local mode="${2:-tech}"

    if [ "$mode" = "dramatic" ]; then
        slow_line "${GRAY}\\\\FS01\\Confidential\\${SOURCE_BASENAME} — mở trên macOS...${NC}" 0.3
        macos_open_evidence "$docx"
        return 0
    fi

    echo -e "${WHITE}Đường dẫn (phải Lưu đúng file này):${NC}"
    echo -e "  ${CYAN}$(cd "$(dirname "$docx")" && pwd)/$(basename "$docx")${NC}"
    echo ""
    echo -e "  1. File đã mở trên macOS — cuộn lên ${BOLD}trang bìa canary${NC}"
    echo -e "  2. Xóa ${RED}${SUSPECT_USER}${NC} và ${RED}${SUSPECT_IP}${NC} (hoặc sửa bất kỳ chỗ nào)"
    echo -e "  3. ${BOLD}Cmd+S${NC} rồi quay terminal"
    echo ""
    macos_open_evidence "$docx"
    auto_watch_after_open
}

# Kịch bản LIVE dramatic — Word thật, không menu T/E; kể theo timeline vụ án
dramatic_story_demo() {
    local docx="$EV_DIR/$EV001_NAME"

    if [ ! -f "$MANIFEST" ]; then
        clear
        slow_line "${CYAN}${BOLD}Điều tra viên khởi tạo hồ sơ pháp y...${NC}" 0.8
        init_all_labs
        story_beat "Hồ sơ đã gài thủy vân vô hình — khán giả chưa biết."
    fi

    clear
    echo -e "${BOLD}${BG_CYAN}"
    cat << DRAM
╔══════════════════════════════════════════════════════════════════════╗
║  LIVE — ${ORG_NAME} | nguồn ${SOURCE_BASENAME}
║  Đóng vai ${SUSPECT_USER} — thao tác Word trên bản đã gài canary
╚══════════════════════════════════════════════════════════════════════╝
DRAM
    echo -e "${NC}"

    slow_line "  ${YELLOW}20:15${NC}  Event 4624 — ${RED}${SUSPECT_USER}${NC} đăng nhập ngoài giờ (${SUSPECT_IP})" 0.4
    slow_line "  ${YELLOW}20:18${NC}  Mở ${BOLD}${SOURCE_BASENAME}${NC} trên macOS (Finder + app mặc định)..." 0.3
    macos_open_evidence "$docx"

    echo ""
    slow_line "${BOLD}Trong Word:${NC} sửa nội dung hoặc xóa ${SUSPECT_USER}/${SUSPECT_IP} → ${BOLD}Cmd+S${NC}." 0.4
    auto_watch_after_open
    local tampered=1

    echo ""
    slow_line "${MAGENTA}${BOLD}Tương quan:${NC} Sửa tài liệu → nén zip → upload 4.5 GB Google Drive" 0.5
    slow_line "${WHITE}        Thủy vân zero-width trong document.xml vẫn tố cáo ${SUSPECT_USER}.${NC}" 0.5

    echo ""
    read -r -p "  ${CYAN}Khôi phục snapshot gốc cho lớp thấy D_bit = 0? (Y/n): ${NC}" rb
    if [[ ! "$rb" =~ ^[Nn]$ ]]; then
        slow_line "${GRAY}        Điều tra viên nạp lại bản Read-Only từ Snapshot Vault...${NC}" 0.5
        rollback_snapshot
        clear
        slow_line "${GREEN}${BOLD}        Mọi hash khớp lại — D_bit = 0.${NC}" 0.6
        verify_engine_core
    fi

    echo ""
    slow_line "${GREEN}${BOLD}  Kết thúc kịch bản live.${NC}" 0.4
    read -r -p "  Nhấn [Enter] về menu..."
}

# ==============================================================================
# THUẬT TOÁN 1: ZERO-WIDTH CANARY (ủy quyền cho tools/docx_canary.py)
# ==============================================================================
inject_canary_trap() {
    local tag="$1"
    local target="$2"
    docx_tool wrap \
        --src "$SOURCE_DOCX" \
        --dst "$target" \
        --tag "$tag" \
        --source-name "$SOURCE_BASENAME" \
        --user "$SUSPECT_USER" \
        --ip "$SUSPECT_IP" \
        --org "$ORG_NAME" \
        --when "$CANARY_WHEN"
}

decode_canary_trap() {
    local target="$1"
    docx_tool decode "$target" 2>/dev/null
}

# ==============================================================================
# THUẬT TOÁN 2: KHOẢNG CÁCH HAMMING BIT-LEVEL & SAC AVALANCHE
# ==============================================================================
analyze_hamming_math() {
    local h1="$1"
    local h2="$2"
    local visual_out=""
    local hex_diff=0
    local bit_diff=0
    local popcount=(0 1 1 2 1 2 2 3 1 2 2 3 2 3 3 4)
    local i c1 c2 v1 v2 xor_val

    for (( i=0; i<64; i++ )); do
        c1="${h1:$i:1}"
        c2="${h2:$i:1}"
        v1=$((16#$c1))
        v2=$((16#$c2))
        xor_val=$(( v1 ^ v2 ))
        bit_diff=$(( bit_diff + ${popcount[$xor_val]} ))
        if [ "$c1" == "$c2" ]; then
            visual_out+="${GRAY}${c2}${NC}"
        else
            visual_out+="${RED}${c2}${NC}"
            hex_diff=$((hex_diff + 1))
        fi
    done

    local sac_pct hex_pct
    sac_pct=$(awk "BEGIN {printf \"%.2f\", ($bit_diff / 256) * 100}")
    hex_pct=$(awk "BEGIN {printf \"%.2f\", ($hex_diff / 64) * 100}")

    echo -e "     ├─ ${WHITE}Vector Hash Gốc H₀${NC} : ${GREEN}${h1}${NC}"
    echo -e "     ├─ ${WHITE}Vector Hash Mới Hₜ${NC} : ${visual_out}"
    echo -e "     ├─ ${CYAN}[TOÁN HỌC HAMMING]${NC} : D_hex = ${RED}${hex_diff}/64 ký tự (${hex_pct}%)${NC}"
    echo -e "     └─ ${CYAN}[ĐỊNH LÝ THÁC ĐỔ]${NC}  : D_bit = ∑(H₀⊕Hₜ) = ${RED}${bit_diff}/256 bits đảo (${sac_pct}% ~ SAC 50%)${NC}"
}

# ==============================================================================
# THUẬT TOÁN 3: CHUỖI HASH-CHAIN
# L_k = SHA256( Timestamp || Action || L_{k-1} )
# ==============================================================================
write_hash_chain_log() {
    local action="$1"
    local ts prev_hash raw_entry curr_hash
    # Action must not contain " | " — that is the record delimiter.
    action=$(printf '%s' "$action" | sed 's/ | /; /g')
    ts=$(date +"%Y-%m-%d %H:%M:%S")
    prev_hash="0000000000000000000000000000000000000000000000000000000000000000"
    if [ -f "$LOG_FILE" ] && [ -s "$LOG_FILE" ]; then
        prev_hash=$(tail -n 1 "$LOG_FILE" | awk -F' \\| ' '{print $NF}')
    fi
    raw_entry="${ts} | ${action} | PREV:${prev_hash}"
    curr_hash=$(sha256_str "$raw_entry")
    echo "${raw_entry} | ${curr_hash}" >> "$LOG_FILE"
}

# ==============================================================================
# [PHÍM 1] LAB 1–3: BỌC DOCX, ẢNH ĐĨA, SNAPSHOT, MANIFEST, CoC
# ==============================================================================
init_all_labs() {
    clear
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║  [LAB 1–3] KHỞI TẠO: ${SOURCE_BASENAME} + canary + snapshot + MANIFEST${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"

    if [ ! -f "$SOURCE_DOCX" ]; then
        echo -e "${RED}[!] Không thấy file nguồn: $SOURCE_DOCX${NC}"
        read -r -p "Nhấn [Enter]..."
        return
    fi

    if [ -d "$CASE_DIR" ]; then
        chmod -R 755 "$SNAP_DIR" 2>/dev/null
        rm -rf "$CASE_DIR"
    fi
    mkdir -p "$EV_DIR" "$SNAP_DIR"

    echo -e "${MAGENTA}[*] Bọc ${SOURCE_BASENAME}: trang bìa + Zero-Width Canary...${NC}"
    inject_canary_trap "$CANARY_TAG" "$EV_DIR/$EV001_NAME"
    echo -e "${GREEN}  [✓] EV-001 = $EV001_NAME — mắt thường không thấy thủy vân.${NC}"

    echo -e "${YELLOW}[*] Nén EV-001 thành EV-002_Data_Personal.zip...${NC}"
    (cd "$EV_DIR" && rm -f EV-002_Data_Personal.zip && zip -q "EV-002_Data_Personal.zip" "$EV001_NAME")
    echo -e "${GREEN}  [✓] EV-002_Data_Personal.zip${NC}"

    cat > "$EV_DIR/EV-003_Windows_Security.log" << EVEOF
[Windows Security Event Log]
Event 4624 | $(date '+%Y-%m-%d') 20:15:33 | ${SUSPECT_USER} | ${ORG_NAME} | Logon Type 2 | ${SUSPECT_IP} | After-Hours
Event 4663 | $(date '+%Y-%m-%d') 20:18:07 | ${SUSPECT_USER} | \\\\FS01\\Confidential\\${SOURCE_BASENAME} | ReadData
Event 4688 | $(date '+%Y-%m-%d') 20:44:01 | ${SUSPECT_USER} | 7z.exe | "7z.exe" a -tzip Data_Personal.zip D:\\Confidential\\${SOURCE_BASENAME} -mx9
Event 4634 | $(date '+%Y-%m-%d') 23:31:45 | ${SUSPECT_USER} | ${ORG_NAME} | Logoff
EVEOF

    cat > "$EV_DIR/EV-004_Firewall_Outbound.log" << EVEOF
[Firewall/PCAP Outbound Log — Zeek Format]
$(date '+%Y-%m-%d') 21:15:00 | ${SUSPECT_IP}:58420 -> 142.250.185.46:443 | HTTPS/TLS1.3 | SNI=drive.google.com | bytes_out=4831838208 | pkts_out=3208419 | duration=7200s | file=Data_Personal.zip | method=POST /upload/drive/v3/files?uploadType=resumable
EVEOF
    echo -e "${GREEN}  [✓] EV-003 EventLog + EV-004 Firewall Outbound${NC}"

    echo -e "${YELLOW}[*] Lab 1: tạo ảnh đĩa bit-stream (dd portable)...${NC}"
    portable_dd_image "$DISK_IMG"
    echo -e "${GREEN}  [✓] Ảnh đĩa: $DISK_IMG${NC}"
    write_hash_chain_log "LAB1_DISK_IMAGE: Created bit-stream disk image $DISK_IMG via dd (5MB sim)"

    echo -e "${YELLOW}[*] Lab 2: Snapshot → chmod 444 (Read-Only)...${NC}"
    cp -R "$EV_DIR/." "$SNAP_DIR/"
    chmod 444 "$SNAP_DIR/"* 2>/dev/null
    echo -e "${GREEN}  [✓] Snapshot khóa quyền ghi.${NC}"
    write_hash_chain_log "LAB2_SNAPSHOT: Frozen evidence in Read-Only Snapshot vault (chmod 444)"

    echo -e "${YELLOW}[*] Lab 3: shasum -a 256 EV-* > MANIFEST.sha256...${NC}"
    (cd "$EV_DIR" && shasum -a 256 EV-*) > "$MANIFEST"
    echo -e "${GREEN}  [✓] MANIFEST.sha256:${NC}"
    cat "$MANIFEST"
    write_hash_chain_log "LAB3_MANIFEST: Computed SHA-256 hashes into MANIFEST.sha256 (EV-001 docx → EV-004)"

    cat > "$COC_FILE" << COCEOF
┌────────┬────────────────────────────────────────┬───────────────────┬──────────────────┬─────────────────────┬──────────────────────────────────────────┐
│ Mã EV  │ Tên Chứng Cứ (Artifact)                │ Người Giao        │ Người Nhận       │ Thời Gian           │ Mục Đích (Chain of Custody)              │
├────────┼────────────────────────────────────────┼───────────────────┼──────────────────┼─────────────────────┼──────────────────────────────────────────┤
│ EV-001 │ ${EV001_NAME}
│ EV-002 │ EV-002_Data_Personal.zip               │ Đội SOC           │ DFIR Lead        │ $(date '+%d/%m/%Y %H:%M:%S') │ File nén — bằng chứng exfiltration       │
│ EV-003 │ EV-003_Windows_Security.log            │ Quản trị viên     │ DFIR Lead        │ $(date '+%d/%m/%Y %H:%M:%S') │ Xác minh đăng nhập ngoài giờ             │
│ EV-004 │ EV-004_Firewall_Outbound.log           │ Quản trị mạng     │ DFIR Lead        │ $(date '+%d/%m/%Y %H:%M:%S') │ ~4.5GB → drive.google.com                │
└────────┴────────────────────────────────────────┴───────────────────┴──────────────────┴─────────────────────┴──────────────────────────────────────────┘
Nguồn gốc: ${SOURCE_DOCX}
Canary: ${CANARY_TAG}
COCEOF
    write_hash_chain_log "LAB3_COC_FORM: Chain of Custody EV-001→EV-004 source=${SOURCE_BASENAME}"

    echo -e "\n${BG_GREEN} HOÀN TẤT LAB 1–3 ${NC} Sẵn sàng [7] mạng → [4] FIM → [5] vai ${SUSPECT_USER}"
    sleep 1
}

# ==============================================================================
# HÀM LÕI FIM
# ==============================================================================
verify_engine_core() {
    local tampered=0
    echo -e "${WHITE}┌─── [1] SHA-256 INTEGRITY CHECK & HAMMING ANALYSIS ─────────────────────────┐${NC}"
    if [ ! -f "$MANIFEST" ]; then
        echo -e "  ${RED}MANIFEST chưa tạo — chạy [1] trước.${NC}"
        echo -e "${WHITE}└───────────────────────────────────────────────────────────────────────────┘${NC}"
        return 1
    fi
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        local orig_h fname fpath spath curr_h
        orig_h=$(echo "$line" | awk '{print $1}')
        fname=$(echo "$line" | awk '{print $2}')
        fpath="$EV_DIR/$fname"
        spath="$SNAP_DIR/$fname"
        curr_h=$(sha256_file "$fpath")
        if [ "$orig_h" == "$curr_h" ]; then
            echo -e "  ${BG_GREEN} [OK — D_bit=0] ${NC} ${WHITE}${fname}${NC} (${GREEN}${curr_h:0:22}...${NC})"
        else
            echo -e "  ${BG_RED} [ALERT: TAMPERED!] ${NC} ${RED}${fname}${NC}"
            analyze_hamming_math "$orig_h" "$curr_h"
            if [[ "$fname" == *.docx ]]; then
                echo -e "     ├─ ${YELLOW}[COVER DIFF vs SNAPSHOT]${NC}"
                echo -e "     │  ${GRAY}— bản gốc —${NC}"
                docx_tool cover "$spath" 2>/dev/null | sed 's/^/     │  /'
                echo -e "     │  ${GRAY}— bản đang xét —${NC}"
                docx_tool cover "$fpath" 2>/dev/null | sed 's/^/     │  /'
                local hidden_sig
                hidden_sig=$(decode_canary_trap "$fpath")
                echo -e "     └─ ${BG_MAGENTA} ZERO-WIDTH CANARY TRAP KÍCH HOẠT! ${NC}"
                echo -e "        Dù tên trên trang bìa đã bị xóa, document.xml vẫn giữ thủy vân."
                echo -e "        Chữ ký ẩn thu hồi: ${YELLOW}${hidden_sig}${NC}"
            else
                echo -e "     ├─ ${YELLOW}[FORENSIC DIFF vs SNAPSHOT]${NC}:"
                diff -u "$spath" "$fpath" 2>/dev/null | tail -n +4 | sed 's/^/          /' | head -10
            fi
            tampered=1
        fi
    done < "$MANIFEST"
    echo -e "${WHITE}└───────────────────────────────────────────────────────────────────────────┘${NC}"

    echo -e "\n${WHITE}┌─── [2] HASH-CHAIN LOG VERIFICATION (investigation.log) ────────────────────┐${NC}"
    local exp_prev="0000000000000000000000000000000000000000000000000000000000000000"
    local k=1
    if [ -f "$LOG_FILE" ]; then
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            local raw_part rec_prev rec_curr calc_curr act
            rec_curr=$(echo "$line" | awk -F' \\| ' '{print $NF}')
            raw_part=$(echo "$line" | sed 's/ | [a-f0-9]\{64\}$//')
            rec_prev=$(echo "$line" | sed -n 's/.*PREV:\([a-f0-9]\{64\}\).*/\1/p')
            calc_curr=$(sha256_str "$raw_part")
            act=$(echo "$line" | awk -F' \\| ' '{print $2}' | cut -c1-45)
            if [ "$rec_prev" == "$exp_prev" ] && [ "$rec_curr" == "$calc_curr" ]; then
                echo -e "  ${GREEN}[L_${k} VALID]${NC} L_$((k-1))(${GRAY}${rec_prev:0:10}..${NC}) ➔ L_${k}(${CYAN}${rec_curr:0:10}..${NC}) | ${act}"
            else
                echo -e "  ${BG_RED}[L_${k} BROKEN!]${NC} ${RED}Đẳng thức L_${k} ≠ SHA256(D_${k}∥L_$((k-1))) bị phá vỡ!${NC}"
                tampered=1
                break
            fi
            exp_prev="$rec_curr"
            k=$((k + 1))
        done < "$LOG_FILE"
    else
        echo -e "  ${RED}investigation.log chưa tạo.${NC}"
        tampered=1
    fi
    echo -e "${WHITE}└───────────────────────────────────────────────────────────────────────────┘${NC}"
    return $tampered
}

# ==============================================================================
# [PHÍM 4] FIM DAEMON — Ctrl+C chỉ thoát vòng lặp
# ==============================================================================
infinite_fim_daemon() {
    if [ ! -f "$MANIFEST" ]; then
        echo -e "${RED}[!] Chưa khởi tạo. Chạy [1] trước.${NC}"
        sleep 2
        return
    fi
    local cycle=1
    local alert_logged=0
    IN_DAEMON=1
    while [ "$IN_DAEMON" = 1 ]; do
        clear
        echo -e "${MAGENTA}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
        echo -e "${MAGENTA}║  INFINITE FIM DAEMON — GIÁM SÁT TOÀN VẸN THỜI GIAN THỰC                      ║${NC}"
        echo -e "${MAGENTA}║  Chu kỳ #${cycle} | $(date +'%H:%M:%S') | Ctrl+C để về menu (không tắt engine)     ║${NC}"
        echo -e "${MAGENTA}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"
        verify_engine_core
        local res=$?
        if [ "$IN_DAEMON" != 1 ]; then
            break
        fi
        if [ $res -eq 0 ]; then
            echo -e "\n  ${BG_GREEN} HỆ THỐNG AN TOÀN — MỌI SHA-256 KHỚP — D_bit = 0 ${NC}"
            alert_logged=0
        else
            printf '\a'
            echo -e "\n  ${BG_RED} PHÁT HIỆN XÂM NHẬP! CANARY TRAP ĐÃ BẮT ĐƯỢC ${SUSPECT_USER}! ${NC}"
            show_gdrive_upload_alert_compact
            if [ $alert_logged -eq 0 ]; then
                write_hash_chain_log "FIM_DAEMON_ALERT: Tampering detected! Zero-Width Canary Trap triggered!"
                send_imessage_alert
                parse_outbound_log "$EV_DIR/EV-004_Firewall_Outbound.log" 2>/dev/null
                log_simulated_gdrive_upload
                alert_logged=1
            fi
        fi
        cycle=$((cycle + 1))
        sleep 1.5
    done
    IN_DAEMON=0
}

# ==============================================================================
# [PHÍM 5] ĐÓNG VAI TRANVANX — truy cập tailieumat.docx, xóa tên/IP
# ==============================================================================
live_trap_demo() {
    local docx="$EV_DIR/$EV001_NAME"
    if [ ! -f "$docx" ]; then
        echo -e "${RED}[!] Chưa có EV-001. Chạy [1] trước.${NC}"
        sleep 2
        return
    fi

    clear
    echo -e "${YELLOW}╔══════════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${YELLOW}║  FILE SERVER  \\\\FS01\\Confidential\\${SOURCE_BASENAME}${NC}"
    echo -e "${YELLOW}║  User: ${SUSPECT_USER}     IP: ${SUSPECT_IP}${NC}"
    echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${WHITE}Đóng vai ${SUSPECT_USER} — mở ${SOURCE_BASENAME} và sửa / xóa dấu vết trên bìa.${NC}"
    echo -e "${GRAY}Khuyến nghị dramatic tự nhiên: phím ${BOLD}[8]${NC} thay vì menu kỹ thuật.${NC}"
    echo ""
    echo -e "  ${GREEN}[Enter]${NC} ${WHITE}Kịch bản dramatic${NC} (giống [8])"
    echo -e "  ${GREEN}[W]${NC} Word trực tiếp (kỹ thuật)  |  ${GREEN}[T]${NC} xóa nhanh  |  ${GREEN}[E]${NC} editor text"
    echo -e "  ${GRAY}[q]${NC} Hủy"
    echo ""
    read -r -p "Chọn: " choice

    case "$choice" in
        ""|D|d|8)
            dramatic_story_demo
            return
            ;;
        W|w)
            open_docx_for_direct_edit "$docx" tech
            return
            ;;
        T|t)
            docx_tool tamper "$docx" --tokens "$TAMPER_TOKENS"
            write_hash_chain_log "TRAP_DEMO: ${SUSPECT_USER} wiped visible name/IP on EV-001 cover"
            ;;
        E|e)
            local tmp_cover
            tmp_cover=$(mktemp /tmp/dfir_cover.XXXXXX.txt)
            docx_tool cover "$docx" > "$tmp_cover"
            echo -e "${YELLOW}Xóa '${SUSPECT_USER}' và '${SUSPECT_IP}' rồi lưu + thoát editor.${NC}"
            sleep 1
            $(pick_editor) "$tmp_cover"
            docx_tool apply_cover "$docx" "$tmp_cover" --tokens "$TAMPER_TOKENS"
            rm -f "$tmp_cover"
            write_hash_chain_log "TRAP_DEMO: cover text edited on EV-001 via terminal viewer"
            ;;
        q|Q)
            echo -e "${GRAY}Đã hủy.${NC}"
            return
            ;;
        *)
            echo -e "${GRAY}Không rõ — chạy [8] kịch bản dramatic.${NC}"
            dramatic_story_demo
            return
            ;;
    esac

    echo ""
    fire_full_intrusion_response "TRAP_DEMO: cover tampered — auto FIM+Drive+iMessage"
    echo ""
    read -r -p "Nhấn [Enter] để về menu..."
}

# ==============================================================================
# [PHÍM 6] ROLLBACK SNAPSHOT
# ==============================================================================
rollback_snapshot() {
    if [ ! -d "$SNAP_DIR" ]; then
        echo -e "${RED}[!] Chưa có snapshot. Chạy [1] trước.${NC}"
        sleep 2
        return
    fi
    chmod 644 "$SNAP_DIR/"* 2>/dev/null
    chmod 644 "$EV_DIR/"* 2>/dev/null
    cp -f "$SNAP_DIR/"* "$EV_DIR/" 2>/dev/null
    chmod 644 "$EV_DIR/"* 2>/dev/null
    chmod 444 "$SNAP_DIR/"* 2>/dev/null
    write_hash_chain_log "SNAPSHOT_ROLLBACK: Restored original evidence. Hamming D_bit = 0"
    echo -e "\n${BG_GREEN} KHÔI PHỤC THÀNH CÔNG ${NC} Bản gốc Snapshot nạp lại — D_bit = 0!"
    sleep 1
}

on_sigint() {
    if [ "$IN_DAEMON" = 1 ]; then
        IN_DAEMON=0
        echo -e "\n${YELLOW}[*] FIM Daemon dừng. Trở về menu...${NC}"
    else
        echo -e "\n${GRAY}Dùng phím [0] để thoát engine.${NC}"
    fi
}
trap on_sigint SIGINT

# ==============================================================================
# MAIN — mặc định ALL-IN-ONE; --menu để vào lab rời
# ==============================================================================
run_lab_menu() {
    while true; do
        echo -e "\n${CYAN}┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓${NC}"
        echo -e "${CYAN}┃${NC} ${WHITE}DFIR ALL-IN-ONE — ${SOURCE_BASENAME}${NC}"
        echo -e "${CYAN}┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫${NC}"
        echo -e "${CYAN}┃${NC}  ${BG_YELLOW} ${WHITE}[A] / Enter  ALL-IN-ONE (khởi tạo + mở file + FIM + Drive + iMessage) ${NC}${CYAN}┃${NC}"
        echo -e "${CYAN}┃${NC}  ${GREEN}[1]${NC} Lab 1–3   ${GREEN}[2]${NC} Hồ sơ   ${GREEN}[3]${NC} Quét toán học   ${BLUE}[7]${NC} Mạng Zeek/RITA     ${CYAN}┃${NC}"
        echo -e "${CYAN}┃${NC}  ${YELLOW}[4]${NC} FIM daemon   ${YELLOW}[5]${NC} Vai ${SUSPECT_USER}   ${MAGENTA}[6]${NC} Rollback   ${GREEN}[9]${NC} Mở+canh     ${CYAN}┃${NC}"
        echo -e "${CYAN}┃${NC}  ${YELLOW}[8]${NC} Dramatic   ${RED}[0]${NC} Thoát                                              ${CYAN}┃${NC}"
        echo -e "${CYAN}┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛${NC}"
        read -r -p "Chọn (Enter = ALL-IN-ONE): " opt
        case $opt in
            ""|A|a|8|9) all_in_one_demo ;;
            1) init_all_labs ;;
            2)
                clear
                echo -e "${CYAN}=== MANIFEST.sha256 ===${NC}"
                cat "$MANIFEST" 2>/dev/null || echo "(chưa tạo)"
                echo -e "\n${CYAN}=== CHAIN OF CUSTODY ===${NC}"
                cat "$COC_FILE" 2>/dev/null || echo "(chưa tạo)"
                echo -e "\n${CYAN}=== INVESTIGATION LOG ===${NC}"
                nl -ba "$LOG_FILE" 2>/dev/null || echo "(chưa tạo)"
                ;;
            3) clear; verify_engine_core ;;
            4) infinite_fim_daemon ;;
            5) live_trap_demo ;;
            6) rollback_snapshot ;;
            7) run_network_anomaly_analysis ;;
            0) echo -e "${GREEN}Thoát DFIR Engine.${NC}"; exit 0 ;;
            *) echo -e "${RED}Enter hoặc A = all-in-one; 0 thoát.${NC}" ;;
        esac
    done
}

parse_cli "$@"
mkdir -p "$INBOX_DIR"
clear
preflight_check

if [ "$WANT_MENU" = 1 ]; then
    run_lab_menu
else
    all_in_one_demo
    run_lab_menu
fi
