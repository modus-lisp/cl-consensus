;;;; src/cli.lisp — the `cl-consensus' command: run the full node.
;;;;
;;;; THE node: a single-writer daemon that validates each block to the tip (reorg-aware)
;;;; while serving headers/blocks and relaying to inbound peers, with a bitcoind-compatible
;;;; JSON-RPC API (:8432) and a control socket (:4008).  For an RPC server over a static
;;;; chainstate without full validation, call cl-consensus.node:start instead.
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.
;;;; bin/cl-consensus quits with what it returns, and the tests call it in the image --
;;;; which is also how a Lisp machine with no shell runs it:
;;;; (cl-consensus.cli:main '("--help")).

(defpackage #:cl-consensus.cli
  (:use #:cl)
  (:export #:main #:usage))

(in-package #:cl-consensus.cli)

(defun usage (stream)
  (format stream "usage: cl-consensus [-h | --help]

Run the cl-consensus full node: sync from a peer and validate each block to the tip,
serve headers and blocks and relay to inbound peers, with JSON-RPC on :8432 and a
control socket on :4008.  Runs until interrupted (Ctrl-C saves the mempool).
Chainstate lives under ~~/.cl-consensus/.  A mainnet UTXO set is large: give the
Lisp a big heap, e.g. `$LISP --dynamic-space-size 81920 --script bin/cl-consensus'.

options:
  -h, --help          this text

environment:
  CL_CONSENSUS_PEER   the peer to sync from (default: 127.0.0.1, a local bitcoind)
  BITCOIND_DATADIR    where to read headers from a bitcoind datadir, if set
  LISP                the Lisp bin/cl-consensus runs on (default: sbcl)
"))

(defun main (args)
  (cond ((intersection args '("-h" "--help") :test #'string=)
         (usage *standard-output*) 0)
        (args
         (format *error-output* "cl-consensus: unexpected argument~p: ~{~a~^ ~}~%~%"
                 (length args) args)
         (usage *error-output*) 2)
        (t (handler-case (progn (run-node) 0)
             (error (e) (format *error-output* "~&cl-consensus: ~a~%" e) 1)))))

(defun run-node ()
  (let ((peer (or (uiop:getenv "CL_CONSENSUS_PEER") "127.0.0.1")))
    (format t "~&[cl-consensus] full node starting — syncing from peer ~a~%~
               [cl-consensus]   (set CL_CONSENSUS_PEER to change; chainstate under ~~/.cl-consensus/)~%"
            peer)
    ;; serve-node blocks forever (accept + read + follow loops); Ctrl-C unwinds it,
    ;; saving the mempool and closing the undo store.
    (cl-consensus.node:serve-node :peer-host peer)))
