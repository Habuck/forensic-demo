#!/bin/bash
# Forensic cơ bản đã tách sang forensic_co_ban/
exec "$(cd "$(dirname "$0")" && pwd)/forensic_co_ban/full_report.sh" "$@"
