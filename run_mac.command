#!/bin/bash
# Email header checker - macOS launcher.
# Double-click to be asked for a file or folder (drag it into the window), or run from Terminal:
#   ./run_mac.command /path/to/headers
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then
    python3 email_fraud_check.py "$@"
else
    echo "Python 3 is not installed."
    echo "Install it free from https://www.python.org/downloads/ (or run: xcode-select --install)."
fi
echo
read -r -p "Press Enter to close this window. "
