;;;; cl-consensus.asd

(defsystem "cl-consensus"
  :description "A from-scratch, clean-room Bitcoin consensus engine and full node
                in Common Lisp — differential-tested to 100% against Bitcoin Core's
                script test suite."
  :version "0.1.0"
  :license "MIT"
  :depends-on ("natrium" "secp256k1-fast" "pagetree" "bordeaux-threads" "json-simple" "cl-transport"
               "cl-transport/sockets" "cl-transport/http-server" "bobbin")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:module "crypto"
      :serial t
      :components ((:file "secp256k1")    ; ECDSA over secp256k1
                   (:file "schnorr")))    ; BIP340 schnorr (taproot)
     (:file "wire")        ; serialization, message envelope, network params
     (:file "encoding")    ; base58check + bech32/bech32m (addresses, xprv/xpub)
     (:file "bip32")       ; HD key derivation (master/CKD, xprv/xpub)
     (:file "tx")          ; transactions (legacy + segwit), txid/wtxid
     (:file "onion")       ; Tor v3 onion addresses + persistent tor peer directory
     (:file "netloop")     ; the net thread + two channels; PAUSE-FOR / WAIT-UNTIL everywhere
     (:file "peer")        ; P2P: handshake, message loop
     (:file "addrman")     ; address pool (dedup) for peer discovery
     (:file "discovery")   ; DNS seeds + getaddr-driven peer pool
     (:file "chain")       ; header chain: PoW, retarget, MTP, sync
     (:file "utxo-disk")   ; mmap open-addressing slot table (disk UTXO core)
     (:file "utxo-pagetree") ; pagetree CoW-B+tree UTXO backend (modus-portable A/B)
     (:file "utxo")        ; UTXO set (in-RAM + disk-backed via utxo-disk / pagetree)
     (:file "block")       ; block parse, merkle root, block download
     (:file "blockstore")  ; append-only raw-block store (serve blocks we've fetched)
     (:file "script")      ; the Script interpreter + sighash (the consensus core)
     (:file "signet")      ; BIP325 signet block signatures (the rule that secures signet)
     (:file "validate")    ; connect/disconnect-block, consensus rules, IBD
     (:file "reorg")       ; tip reorg / best-chain activation
     (:file "mempool")     ; mempool acceptance + relay policy (fee/dust/RBF/eviction)
     (:file "fees")        ; mempool-based fee estimation (estimatesmartfee)
     (:file "serve")       ; network citizen: inbound listener + serve headers/blocks + tx relay
     (:file "node")        ; daemon: JSON-RPC + control socket + consolidated serve-node
     (:file "wallet")      ; HD wallet: addresses, watch/balance, build+sign+broadcast
     (:file "bip39")       ; BIP39 mnemonic seed phrases (entropy<->words, seed)
     (:file "bip39-wordlist") ; canonical 2048-word English list (order matters)
     (:file "shamir")      ; Shamir secret sharing over GF(2^8) (SLIP-0039 field)
     (:file "slip39-wordlist") ; canonical 1024-word SLIP-0039 list (order matters)
     (:file "slip39")      ; SLIP-0039 Shamir backup: split/recover a seed as word mnemonics
     (:file "wallet-store")   ; persist/restore a wallet (seed + tracked coins)
     (:file "rpc-wallet")     ; wallet-backed JSON-RPC (getnewaddress/sendtoaddress/...)
     (:file "taproot-script")  ; BIP341 taproot script-path spend construction
     (:file "cli"))))          ; the cl-consensus command (bin/cl-consensus): MAIN returns an exit code
  :in-order-to ((test-op (test-op "cl-consensus/test"))))

;;; The offline gates: no network, no Bitcoin Core (127.0.0.1 only).  bin/test runs them.
;;; Each inspect/<gate>.lisp defines (<gate>:run), true on success; inspect/gates.lisp runs
;;; them all and SIGNALS AN ERROR on a failure, since test-op ignores what PERFORM returns.
;;; The differential gates against Core (inspect/regression.sh, core-diff, oracle, ...) need
;;; a peer or Core's vectors and stay out of here.
(defsystem "cl-consensus/test"
  :description "cl-consensus's offline gate suite."
  :depends-on ("cl-consensus" "cl-consensus/ots" "sb-posix")
  :components
  ((:module "inspect"
    :serial t
    :components ((:file "bip39-test")
                 (:file "slip39-test")
                 (:file "slip39-vectors")   ; sets slip39-test::*vectors*
                 (:file "wallet-test")
                 (:file "wallet-store-test")
                 (:file "rpc-wallet-test")
                 (:file "rpc-http-test")
                 (:file "netloop-test")
                 (:file "discovery-test")
                 (:file "socks-test")
                 (:file "taproot-script-test")
                 (:file "mempool-test")
                 (:file "blockstore-test")
                 (:file "signet-test")
                 (:file "serve-test")
                 (:file "relay-test")
                 (:file "tx-relay-test")
                 (:file "reorg-equiv")
                 (:file "regtest-test")
                 (:file "fuzz-test")
                 (:file "ots-test")         ; OpenTimestamps proofs (vs the reference client)
                 (:file "cli-test")         ; bin/cl-consensus's arguments, in the image
                 (:file "gates"))))         ; runs every gate above
  :perform (test-op (o c) (uiop:symbol-call '#:cl-consensus.gates '#:run)))

;;; OpenTimestamps: read, write, create, upgrade and verify .ots proofs, the Bitcoin
;;; attestations checked against the node's own header chain.  Its own system because
;;; stamping and upgrading talk to calendars over HTTPS (seal), which the node does not
;;; otherwise need.  `bin/ots' is the command.
(defsystem "cl-consensus/ots"
  :description "OpenTimestamps proofs: parse and write .ots files, stamp with calendars,
                upgrade pending attestations, verify against the node's header chain."
  :depends-on ("cl-consensus" "natrium" "seal/http")
  :components ((:module "src" :serial t :components ((:file "ots") (:file "ots-cli")))))

;;; Optional: Tor in this process.  Loading this pulls in cl-tor (via cl-tor-transport):
;;; :tor dials -- and .onion ones, which the peer manager then makes from its directory --
;;; go through cl-tor's SOCKS5 proxy, started on first use (src/tor-proxy.lisp), unless
;;; CL-CONSENSUS.PEER:*TOR-PROXY* names a tor daemon's; and the node can run its own onion
;;; service.  Kept
;;; separate so the core node has no hard dependency on cl-tor / cl+ssl — load
;;; "cl-consensus/tor" instead of "cl-consensus" when you want onion peering.
(defsystem "cl-consensus/tor"
  :description "cl-consensus plus the cl-tor :tor backend, so .onion peers are dialable
                AND the node can run its own v3 onion service (inbound over Tor)."
  :depends-on ("cl-consensus" "cl-tor-transport")
  :components ((:module "src" :components ((:file "onion-service")
                                           (:file "tor-proxy")))))   ; cl-tor's SOCKS5 proxy, for :tor dials
