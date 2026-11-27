#!/usr/bin/env bash
# inspect/run-all.sh — run the full OFFLINE gate suite (no network / no Bitcoin Core).
#
#   inspect/run-all.sh
#
# Each gate is a self-contained inspect/<name>.lisp defining (<name>:run) which returns
# T on success.  This runs them all, prints a pass/fail summary, and exits non-zero if
# any gate fails.  For the differential-vs-Core regression (needs Core's vectors + a
# peer), see inspect/regression.sh separately.
set -u
cd "$(dirname "$0")/.."                       # repo root
ROOT="$(pwd -P)"
SBCL="${SBCL:-sbcl}"

# Let ASDF find cl-consensus + its deps (secp256k1-fast, pagetree) in either layout:
#   - submodules:  <repo>/deps/{secp256k1-fast,pagetree,json-simple}   (git clone --recursive)
#   - siblings:    <parent>/{cl-consensus,secp256k1-fast,pagetree}
export CL_SOURCE_REGISTRY="(:source-registry (:tree \"$ROOT\") (:tree \"$ROOT/..\") :inherit-configuration)"

GATES=(
  bip39-test            # BIP39 mnemonics (vs Trezor vectors)
  slip39-test           # Shamir + SLIP-0039 backup (vs 45 official vectors)
  wallet-test           # encodings + BIP32 + watch/balance + build/sign/verify
  wallet-store-test     # wallet persistence (incl. encrypted)
  rpc-wallet-test       # wallet-backed JSON-RPC
  rpc-http-test         # the JSON-RPC HTTP server vs curl + Python http.client; control socket
  netloop-test          # the net thread + owner pump; RPC and control through the owner (serve-node)
  discovery-test        # parallel dialing + the peer manager on the owner, vs fake peers on 127.0.0.1
  socks-test            # :socks5 / :tor / .onion dials through a SOCKS5 proxy, spoken by the net thread
  taproot-script-test   # BIP341 taproot script-path spends
  mempool-test          # policy + RBF + eviction + on-block + persistence
  blockstore-test       # append-only block store + torn-tail recovery
  signet-test           # BIP325 signet block signatures (vs real devnet blocks)
  serve-test            # inbound handshake + serve headers/blocks
  relay-test            # block relay (inv + BIP130 headers announce)
  tx-relay-test         # tx relay (accept + inv + serve + orphans)
  reorg-equiv           # reorg == fresh winning branch
  regtest-test          # real-mined: genesis + mine->send->confirm + reorg
  fuzz-test             # adversarial fuzzing of the untrusted-input parsers
)

pass=0; fail=0; failed=()
echo "== cl-consensus offline gate suite (${#GATES[@]} gates) =="
for g in "${GATES[@]}"; do
  printf '  %-22s ' "$g"
  start=$SECONDS
  if "$SBCL" --non-interactive --load "inspect/$g.lisp" \
        --eval "(unless ($g:run) (sb-ext:exit :code 1))" >/tmp/gate-$g.log 2>&1; then
    printf 'PASS  (%ds)\n' $((SECONDS-start)); pass=$((pass+1))
  else
    printf 'FAIL  (%ds)  -> /tmp/gate-%s.log\n' $((SECONDS-start)) "$g"; fail=$((fail+1)); failed+=("$g")
  fi
done
echo "== $pass passed, $fail failed =="
if [ $fail -gt 0 ]; then echo "failed: ${failed[*]}"; exit 1; fi
