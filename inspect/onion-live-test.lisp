;;;; inspect/onion-live-test.lisp — the node's own onion service, and an inbound peer over
;;;; it, against the LIVE Tor network (not in run-all; needs the network).  The same file on
;;;; SBCL and on modus:
;;;;
;;;;   $LISP --non-interactive --load inspect/onion-live-test.lisp --eval '(onion-live-test:run)'
;;;;
;;;; Our own node only: no Bitcoin peer is dialled.  One node process plays both ends:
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

(defpackage :onion-live-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:p :cl-consensus.peer)
                    (:s :cl-consensus.serve) (:os :cl-consensus.onion-service)
                    (:tp :cl-consensus.tor-proxy)
                    (:dir :cl-tor.directory) (:link :cl-tor.link))
  (:export #:run))
(in-package :onion-live-test)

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

(defvar *pong* nil)

(defun run ()
  (setf *ok* t *checks* 0)
  (format t "~&== onion-live-test (~a), live Tor ==~%" (lisp-implementation-type))
  (nl:start-net)
  (let ((t0 (get-universal-time)) (out nil) (listen-port nil))
    (unwind-protect
         (let ((p:*tor-proxy* nil)
               (onion (os:start-onion-service :num-intros 3 :start-height 7 :max-peers 8)))
           (setf listen-port (os:onion-service-listen-port))
           (nl:wait-until #'os:onion-service-published-p :timeout 1200)
           (check "1: the node's onion service is up and its descriptor published"
                  (os:onion-service-published-p) onion)
           (format t "  (published after ~d s)~%" (- (get-universal-time) t0)) (finish-output)
           ;; a fresh descriptor takes a while to be found: a few tries, a pause between
           (loop for try from 1 to 5
                 until out
                 do (let ((t1 (get-universal-time)))
                      (setf out (handler-case (p:connect-peer onion :port 8333 :start-height 3 :timeout 600)
                                  (serious-condition (e)
                                    (format t "  connect-peer try ~d (~d s): ~a~%" try
                                            (- (get-universal-time) t1) e)
                                    (finish-output) nil)))
                      (if out
                          (format t "  (connected on try ~d after ~d s)~%" try (- (get-universal-time) t1))
                          (nl:pause-for 30))))
           (check "2: an outbound peer to the .onion completes its handshake (through cl-tor's proxy)"
                  (and out (p:peer-alive-p out) (eql 7 (p:peer-height out)))
                  (and out (p:peer-height out)))
           (nl:wait-until (lambda () (find-if (lambda (pr) (and (equal (p:peer-host pr) "onion-inbound") (p:peer-alive-p pr))) s:*inbound-peers*))
                          :timeout 120)
           (let ((in (find-if (lambda (pr) (and (equal (p:peer-host pr) "onion-inbound") (p:peer-alive-p pr))) s:*inbound-peers*)))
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
  (format t "~&== onion-live-test: ~d checks, ~:[FAIL~;PASS~] ==~%" *checks* *ok*)
  *ok*)
