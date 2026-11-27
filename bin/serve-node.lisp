;;;; bin/serve-node.lisp — the consolidated node launcher (HARNESS).
;;;;
;;;; One long-lived process: single-writer validating follower + serve headers/blocks +
;;;; tx relay + JSON-RPC.  Resumes from the UTXO store's crash-safe checkpoint each
;;;; (re)start.  This file is reusable — ALL node-specific configuration comes from the
;;;; environment (see bin/serve-node.sh and bin/node.env.example).  Dependencies are
;;;; found through the ASDF source-registry, so set CL_SOURCE_REGISTRY (the supervisor
;;;; does) to a :tree over the cl-consensus checkout and its deps — no hardcoded paths.
(require :asdf)

;; The RPC is cl-transport/http-server (plain HTTP, no hunchentoot, so no cl+ssl) and
;; cl-tor's TLS is seal (pure CL), so the node is FFI-free.

(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus"))

(defun %env (name &optional default) (or (sb-ext:posix-getenv name) default))
(defun %env-flag (name) (let ((e (sb-ext:posix-getenv name))) (and e (string/= e "") (string/= e "0"))))
(defun %env-int (name default) (let ((e (sb-ext:posix-getenv name))) (if e (parse-integer e) default)))
(defun %data (name) (namestring (merge-pathnames name (merge-pathnames ".cl-consensus/"
                                                                       (user-homedir-pathname)))))

;; OUTBOUND transport + optional Tor.  ONION=1 dials .onion peers (clearnet stays on
;; PEER_TRANSPORT); PEER_TRANSPORT=tor routes ALL public peers over Tor; ONION_SERVICE=1
;; runs our own v3 onion service (inbound peers over Tor).  Tor dials go through a SOCKS5
;; proxy: TOR_PROXY=host:port names one (a tor daemon's SocksPort), else cl-tor's own is
;; started in this process (cl-consensus/tor, cl-tor via seal).  PEER_TRANSPORT=socks5 goes
;; through SOCKS_PROXY=host:port (default 127.0.0.1:9050).  Nothing Tor loads otherwise.
(defparameter *onion-service-p* (%env-flag "ONION_SERVICE"))
(flet ((hostport (e) (let ((c (position #\: e :from-end t)))
                       (cons (subseq e 0 c) (parse-integer e :start (1+ c))))))
  (let ((tp (sb-ext:posix-getenv "PEER_TRANSPORT"))
        (tor-proxy (%env "TOR_PROXY")) (socks-proxy (%env "SOCKS_PROXY")))
    (when (and tor-proxy (string/= tor-proxy ""))
      (setf cl-consensus.peer:*tor-proxy* (hostport tor-proxy)))
    (when (and socks-proxy (string/= socks-proxy ""))
      (setf cl-transport:*socks-proxy* (hostport socks-proxy)))
    (when (or *onion-service-p*
              (and (null cl-consensus.peer:*tor-proxy*)
                   (or (%env-flag "ONION") (and tp (string-equal tp "tor")))))
      (handler-bind ((warning #'muffle-warning))
        (asdf:load-system "cl-consensus/tor")))
    (setf cl-consensus.peer:*peer-transport*
          (cond ((and tp (string-equal tp "tor")) :tor)
                ((and tp (string-equal tp "socks5")) :socks5)
                (t :direct)))))

;; NETWORK picks the chain: mainnet (default) | testnet | regtest | signet.
;;
;; SIGNET_CHALLENGE selects a PRIVATE signet — pass the `signetchallenge=` value
;; from that chain's bitcoin.conf.  Everything else follows from it: the P2P magic
;; is derived from the challenge, so this node can only handshake with peers on the
;; same signet, and BIP325 validation checks every block's coinbase signature
;; against it.  That check is not optional there — signet's proof-of-work is
;; trivial by design, so the signature is what actually secures the chain.
(let ((net (sb-ext:posix-getenv "NETWORK"))
      (challenge (sb-ext:posix-getenv "SIGNET_CHALLENGE")))
  (cond ((and challenge (string/= challenge ""))
         (cl-consensus.wire:select-signet challenge))
        ((and net (string/= net ""))
         (cl-consensus.wire:select-network (intern (string-upcase net) :keyword)))))
(format t "~&[cl-consensus] network ~(~a~), p2p port ~d~%"
        (cl-consensus.wire:net-name cl-consensus.wire:*network*)
        (cl-consensus.wire:net-port cl-consensus.wire:*network*))

;; GC more often (1 GB) so transient flush-churn doesn't spike to OOM before a collect.
(setf (sb-ext:bytes-consed-between-gcs) (* 1 1024 1024 1024))

(cl-consensus.node:serve-node
  :store         (%env "PT_STORE"      (%data "live.pt"))
  :block-store   (%env "SERVE_BLOCKS"  (%data "blocks.dat"))
  :mempool-path  (%env "SERVE_MEMPOOL" (%data "mempool.dat"))
  :peer-host     (%env "SERVE_PEER" "127.0.0.1")
  :conns         (%env-int "CONNS" 2)
  :cache-gb      (%env-int "PT_CACHE_GB" 8)
  :listen-port   (%env-int "SERVE_PORT" (cl-consensus.wire:net-port cl-consensus.wire:*network*))
  :rpc-port      (%env-int "RPC_PORT" 8432)
  :archive       (%env-flag "ARCHIVE")
  :archive-peers (%env-int "ARCHIVE_PEERS" 16)
  ;; PRUNE=N keeps only the last N blocks (PRUNE=1 -> the 288 default); implies no archive.
  :prune         (let ((e (sb-ext:posix-getenv "PRUNE")))
                   (cond ((or (null e) (string= e "") (string= e "0")) nil)
                         (t (or (ignore-errors (parse-integer e)) t))))
  :onion-service *onion-service-p*
  :poll          (%env-int "POLL" 30)
  ;; DISCOVER=0: follow SERVE_PEER only, no peer manager (a private devnet has no other
  ;; peers).  CONTROL=0: no control socket (it is a fixed port, so two nodes on one host
  ;; collide).
  :discover      (%env-int "DISCOVER" 8)
  :control       (not (equal (%env "CONTROL" "1") "0")))
(sb-ext:exit :code 0)
