;;;; inspect/gates.lisp — run every offline gate in cl-consensus/test, in this image.
;;;;
;;;; Each gate is an inspect/<name>.lisp whose (<name>:run) returns true on success.  RUN
;;;; calls them all, prints a summary, and SIGNALS AN ERROR if any failed: test-op ignores
;;;; what PERFORM returns, so a NIL would pass the suite.  No network, no Bitcoin Core; for
;;;; the differential regression against Core see inspect/regression.sh.

(defpackage #:cl-consensus.gates (:use #:cl) (:export #:run #:*gates*))
(in-package #:cl-consensus.gates)

(defparameter *gates*
  '("BIP39-TEST"            ; BIP39 mnemonics (vs Trezor vectors)
    "SLIP39-TEST"           ; Shamir + SLIP-0039 backup (vs 45 official vectors)
    "WALLET-TEST"           ; encodings + BIP32 + watch/balance + build/sign/verify
    "WALLET-STORE-TEST"     ; wallet persistence (incl. encrypted)
    "RPC-WALLET-TEST"       ; wallet-backed JSON-RPC
    "RPC-HTTP-TEST"         ; the JSON-RPC HTTP server vs curl + Python http.client; control socket
    "NETLOOP-TEST"          ; the net thread + owner pump; RPC and control through the owner
    "DISCOVERY-TEST"        ; parallel dialing + the peer manager, vs fake peers on 127.0.0.1
    "SOCKS-TEST"            ; :socks5 / :tor / .onion dials through a SOCKS5 proxy
    "TAPROOT-SCRIPT-TEST"   ; BIP341 taproot script-path spends
    "MEMPOOL-TEST"          ; policy + RBF + eviction + on-block + persistence
    "BLOCKSTORE-TEST"       ; append-only block store + torn-tail recovery
    "SIGNET-TEST"           ; BIP325 signet block signatures (vs real devnet blocks)
    "SERVE-TEST"            ; inbound handshake + serve headers/blocks
    "RELAY-TEST"            ; block relay (inv + BIP130 headers announce)
    "TX-RELAY-TEST"         ; tx relay (accept + inv + serve + orphans)
    "REORG-EQUIV"           ; reorg == fresh winning branch
    "REGTEST-TEST"          ; real-mined: genesis + mine->send->confirm + reorg
    "FUZZ-TEST"             ; adversarial fuzzing of the untrusted-input parsers
    "OTS-TEST"              ; OpenTimestamps proofs (vs the reference client's examples)
    "CL-CONSENSUS.CLI-TEST")) ; bin/cl-consensus's arguments

(defun run-gate (name)
  "(NAME:RUN) => true when it passed; an error inside it counts as a failure."
  (handler-case (funcall (find-symbol "RUN" name))
    (error (e) (format t "~&~a: ~a~%" name e) nil)))

(defun run ()
  (let ((failed '()))
    (format t "~&== cl-consensus offline gate suite (~d gates) ==~%" (length *gates*))
    (dolist (g *gates*)
      (let* ((start (get-internal-real-time))
             (ok (run-gate g)))
        (unless ok (push g failed))
        (format t "~&  ~(~22a~) ~:[FAIL~;PASS~]  (~,1fs)~%" g ok
                (/ (- (get-internal-real-time) start) internal-time-units-per-second))))
    (format t "~&== ~d passed, ~d failed ==~%" (- (length *gates*) (length failed)) (length failed))
    (when failed
      (error "cl-consensus gates failed: ~(~{~a~^ ~}~)" (reverse failed)))
    t))
