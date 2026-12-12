#!/usr/bin/env bash
set -euo pipefail
DEST="$(realpath -m "${1:-./uftrace-research}")"
BASE="${BASE_COMMIT:-676655da61714dffe95462640130c0a4fff264f1}"
if test -e "$DEST"; then echo "Choose a new checkout path: $DEST" >&2; exit 2; fi
git clone https://github.com/namhyung/uftrace.git "$DEST"
cd "$DEST"
git checkout --detach "$BASE"
git switch -c autoresearch/python-stability
./configure --prefix="$DEST/_install"
make -j"${JOBS:-4}"
make install
"$DEST/_install/bin/uftrace" --version
test -f "$DEST/_install/lib/uftrace/uftrace_python.so" || { echo "Python extension missing: install matching python3-dev and pkg-config, then configure a fresh checkout"; exit 2; }
