#!/bin/bash
# All-in-one: mọi file .docx → canary + FIM + iMessage + Drive
#   ./demo.sh
#   ./demo.sh /path/to/any.docx
#   ./demo.sh --user alice --ip 10.0.0.8 hopdong.docx
#   ./demo.sh --menu
cd "$(dirname "$0")"
exec ./fim_quantum_trap.sh "$@"
