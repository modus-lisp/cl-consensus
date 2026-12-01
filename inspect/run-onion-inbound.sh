#!/usr/bin/env bash
# inspect/run-onion-inbound.sh [sbcl|modus] -- inspect/onion-inbound-test.lisp against cl-tor's
# fake Tor network (cl-tor's inspect/fake-tor-net.lisp, run on SBCL) on 127.0.0.1.  MODUS names
# the modus binary (default: modus on PATH).  Nothing listens after it returns.
set -u
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"
who=${1:-sbcl}
export CL_SOURCE_REGISTRY=${CL_SOURCE_REGISTRY:-"(:source-registry (:tree \"$ROOT\") (:tree \"$ROOT/..\") :inherit-configuration)"}
fake=""
for f in "$ROOT/../cl-tor/inspect/fake-tor-net.lisp" "$ROOT/deps/cl-tor/inspect/fake-tor-net.lisp"; do
  [ -f "$f" ] && { fake="$f"; break; }
done
[ -n "$fake" ] || { echo "cl-tor's inspect/fake-tor-net.lisp not found"; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/onion-inbound.XXXXXX")
export HOME="$work/home"; mkdir -p "$HOME"          # cl-tor's guard set is per run
portfile="$work/ports"
"${LISP:-sbcl}" --script "$fake" "$portfile" 3600 > "$work/fake.log" 2>&1 &
fpid=$!
for i in $(seq 1 600); do [ -s "$portfile" ] && break; sleep 0.2; done
if [ ! -s "$portfile" ]; then echo "the fake network did not start"; cat "$work/fake.log"; kill $fpid; exit 2; fi
export FAKE_TOR="$(cat "$portfile")"
cat > "$work/run.lisp" <<LISP
(load "$ROOT/inspect/onion-inbound-test.lisp")
(sb-ext:exit :code (if (funcall (find-symbol "RUN" "ONION-INBOUND-TEST")) 0 1) :abort t)
LISP
if [ "$who" = modus ]; then "${MODUS:-modus}" --script "$work/run.lisp"; rc=$?
else "${LISP:-sbcl}" --script "$work/run.lisp"; rc=$?; fi
rm -f "$portfile"; wait $fpid
[ -n "${KEEP_FAKE_LOG:-}" ] && cat "$work/fake.log"
rm -rf "$work"
exit $rc
