#!/bin/bash
# Email header checker - macOS launcher.
# Double-click to be asked for a file or folder (drag it into the window), or run from Terminal:
#   bash run_mac.command /path/to/headers
# Needs no administrator rights. It uses the first Python 3.8 or newer that it finds, and it
# never starts the Apple installer for the command-line developer tools (that installer asks for
# an administrator password).
cd "$(dirname "$0")" || exit 1

# True when the Python at $1 runs and is version 3.8 or newer.
usable() {
    [ -x "$1" ] && "$1" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1
}

PY=""
for cand in "$(command -v python3 2>/dev/null)" \
            "$HOME/.local/bin/python3" "$HOME"/.local/bin/python3.[0-9]* \
            /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
            /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    [ -n "$cand" ] || continue
    # /usr/bin/python3 is a stub until Apple's command-line developer tools are installed; running
    # it without them opens an installer that needs an administrator password. Skip it then.
    if [ "$cand" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
        continue
    fi
    if usable "$cand"; then
        PY="$cand"
        break
    fi
done

if [ -n "$PY" ]; then
    "$PY" email_fraud_check.py "$@"
else
    echo "Python 3 (version 3.8 or newer) was not found."
    echo "Ways to get it without an administrator password are in README.md, section"
    echo "\"Requirements\". On a Mac managed by your organisation, the Self Service app may"
    echo "also offer Python or the command-line developer tools."
fi
echo
read -r -p "Press Enter to close this window. "
