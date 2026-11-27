;;;; inspect/onion-inbound-test.lisp — the node's own onion service, and an inbound peer over
;;;; it, OFFLINE: against cl-tor's fake Tor network on 127.0.0.1 (cl-tor's
;;;; inspect/fake-tor-net.lisp: a directory authority and nine relays speaking the real
;;;; protocol over plain TCP).  The same file on SBCL and on modus:
;;;;
;;;;   inspect/run-onion-inbound.sh sbcl|modus     (starts the fake network first)
;;;;
;;;; FAKE_TOR="OR-PORT DIR-PORT" names the network.  One node process plays both ends:
;;;;   1. START-ONION-SERVICE on the owner: two intro points up and the descriptor published
;;;;      (cl-tor's intro / publish threads; the owner steps the service as it pumps);
;;;;   2. an OUTBOUND peer to that .onion, dialled by the net thread through cl-tor's
;;;;      in-process SOCKS proxy (its connection thread runs CONNECT-ONION, asking the owner
;;;;      for the directory) -- the version handshake completes;
;;;;   3. the INBOUND side is an ordinary net-layer connection: the rendezvous stream spliced
;;;;      to the service's local listener, accepted by the net thread, handshaken and
;;;;      registered by the owner (host "onion-inbound") -- no reader thread;
;;;;   4. a ping goes out and its pong comes back over the onion;
;;;;   5. stopping the service, the proxy and the net layer leaves nothing listening.
(require :asdf)
(let ((init (find-symbol "INITIALIZE-SOURCE-REGISTRY" "ASDF")))
  (when (and init (fboundp init) (not (uiop:getenv "CL_SOURCE_REGISTRY")))
    (funcall init (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
                    `(:source-registry (:tree ,(merge-pathnames "../../" here)) :inherit-configuration)))))
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus/tor"))

(defpackage :onion-inbound-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:p :cl-consensus.peer)
                    (:s :cl-consensus.serve) (:os :cl-consensus.onion-service)
                    (:tp :cl-consensus.tor-proxy)
                    (:dir :cl-tor.directory) (:link :cl-tor.link))
  (:export #:run))
(in-package :onion-inbound-test)

(defvar *ok* t)
(defvar *checks* 0)
(defun check (name got &optional detail)
  (incf *checks*)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun refused-p (port)
  (handler-case (progn (cl-transport.sockets:tcp-close
                        (cl-transport.sockets:tcp-connect "127.0.0.1" port :timeout-secs 5))
                       nil)
    (error () t)))

(defun %use-fake-network ()
  (let ((ports (mapcar #'parse-integer
                       (uiop:split-string (string-trim " " (or (uiop:getenv "FAKE_TOR")
                                                               (error "FAKE_TOR is not set")))
                                          :separator " "))))
    (setf dir:*authorities* (list (list "fake" "127.0.0.1" (second ports)
                                        "0000000000000000000000000000000000000000"))
          dir:*verify-consensus* nil
          link:*plain-links* t
          link:*dial-host* "127.0.0.1")))

(defvar *pong* nil)

(defun run ()
  (setf *ok* t *checks* 0)
  (format t "~&== onion-inbound-test (~a) ==~%" (lisp-implementation-type))
  (%use-fake-network)
  (nl:start-net)
  (let ((t0 (get-universal-time)) (out nil) (listen-port nil))
    (unwind-protect
         (let ((p:*tor-proxy* nil)
               (onion (os:start-onion-service :num-intros 2 :start-height 7 :max-peers 8)))
           (setf listen-port (os:onion-service-listen-port))
           (nl:wait-until #'os:onion-service-published-p :timeout 900)
           (check "1: the node's onion service is up and its descriptor published"
                  (os:onion-service-published-p) onion)
           (format t "  (published after ~d s)~%" (- (get-universal-time) t0)) (finish-output)
           (setf out (handler-case (p:connect-peer onion :port 8333 :start-height 3 :timeout 900)
                       (serious-condition (e) (format t "  connect-peer: ~a~%" e) nil)))
           (check "2: an outbound peer to the .onion completes its handshake (through cl-tor's proxy)"
                  (and out (p:peer-alive-p out) (eql 7 (p:peer-height out)))
                  (and out (p:peer-height out)))
           (nl:wait-until (lambda () (find "onion-inbound" s:*inbound-peers*
                                           :key #'p:peer-host :test #'equal))
                          :timeout 60)
           (let ((in (find "onion-inbound" s:*inbound-peers* :key #'p:peer-host :test #'equal)))
             (check "3: the inbound side is a net-layer peer the owner registered (onion-inbound)"
                    (and in (p:peer-alive-p in) (eql 3 (p:peer-height in)))
                    (and in (p:peer-height in))))
           (when out
             (setf *pong* nil)
             (p:on out "pong" (lambda (pr payload) (declare (ignore pr)) (setf *pong* (coerce payload 'list))))
             (p:send out "ping" (coerce #(1 2 3 4 5 6 7 8) '(simple-array (unsigned-byte 8) (*))))
             (nl:wait-until (lambda () *pong*) :timeout 120)
             (check "4: a ping over the onion gets its pong back" (equal *pong* '(1 2 3 4 5 6 7 8))
                    *pong*)))
      (when out (ignore-errors (p:disconnect out)))
      (ignore-errors (os:stop-onion-service))
      (ignore-errors (tp:stop-tor-proxy))
      (nl:pause-for 1)
      (nl:stop-net))
    (check "5: stopped -- the service's local listener is closed"
           (or (null listen-port) (refused-p listen-port)) listen-port)
    (format t "  (~d s in all)~%" (- (get-universal-time) t0)))
  (format t "~&== onion-inbound-test: ~d checks, ~:[FAIL~;PASS~] ==~%" *checks* *ok*)
  *ok*)
