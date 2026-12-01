;;;; inspect/tor-proxy-test.lisp — cl-tor's in-process SOCKS5 proxy as the node's way into Tor,
;;;; OFFLINE: started, found, spoken to, stopped.  No circuit is built (that needs the Tor
;;;; network), so no CONNECT is sent -- only the SOCKS5 greeting, which the proxy's connection
;;;; thread answers before it asks the directory for anything.
;;;;
;;;;   $LISP --non-interactive --load inspect/tor-proxy-test.lisp --eval '(tor-proxy-test:run)'
;;;;
;;;; Checked: loading cl-consensus/tor makes Tor available (PEER:*TOR-PROXY-HOOK*); the first
;;;; :TOR route asks the hook, which starts the proxy on 127.0.0.1 at an ephemeral port and
;;;; sets PEER:*TOR-PROXY*; the net thread's dial to it completes the greeting; STOP-TOR-PROXY
;;;; leaves nothing listening.
(require :asdf)
(let ((init (find-symbol "INITIALIZE-SOURCE-REGISTRY" "ASDF")))
  (when (and init (fboundp init))
    (funcall init (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
                    `(:source-registry (:tree ,(merge-pathnames "../../" here)) :inherit-configuration)))))
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus/tor"))

(defpackage :tor-proxy-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:p :cl-consensus.peer)
                    (:tp :cl-consensus.tor-proxy))
  (:export #:run))
(in-package :tor-proxy-test)

(defvar *ok* t)
(defun check (name got &optional detail)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun greet (port)
  "Connect to PORT and send a SOCKS5 greeting: the two-byte answer, or NIL."
  (let ((c (ignore-errors (nl:net-connect "127.0.0.1" port :timeout 5))))
    (when c
      (unwind-protect
           (progn (nl:conn-write c (coerce #(5 1 0) '(simple-array (unsigned-byte 8) (*))))
                  (ignore-errors
                   (let ((nl:*conn-deadline* (+ (get-internal-real-time) (* 10 internal-time-units-per-second))))
                     (coerce (nl:conn-read c 2) 'list))))
        (nl:net-close c)))))

(defun run ()
  (setf *ok* t)
  (format t "~&== tor-proxy-test (~a) ==~%" (lisp-implementation-type))
  (nl:start-net)
  (unwind-protect
       (let ((p:*tor-proxy* nil))
         (check "loading cl-consensus/tor makes Tor available" (p:tor-available-p))
         (let* ((route (p:peer-proxy "example.com" :tor))
                (port (second route)))
           (check "the first :tor route starts cl-tor's proxy on 127.0.0.1, an ephemeral port"
                  (and (equal (first route) "127.0.0.1") (integerp port) (plusp port)
                       (eql port (tp:tor-proxy-port))
                       (equal p:*tor-proxy* (cons "127.0.0.1" port)))
                  (format nil "~a" route))
           (check "a second route reuses it" (eql (second (p:peer-proxy "example.org" :tor)) port))
           (check "it answers a SOCKS5 greeting (no authentication)" (equal (greet port) '(5 0))
                  (format nil "~a" (greet port)))
           (tp:stop-tor-proxy)
           (nl:pause-for 0.5)
           (check "stopped: nothing listens there any more, and *TOR-PROXY* is cleared"
                  (and (null (greet port)) (null p:*tor-proxy*)))))
    (ignore-errors (tp:stop-tor-proxy))
    (nl:stop-net))
  (format t "~&== tor-proxy-test: ~:[FAIL~;PASS~] ==~%" *ok*)
  *ok*)
