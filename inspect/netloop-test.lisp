;;;; inspect/netloop-test.lisp — the net layer (src/netloop.lisp) and what SERVE-NODE builds on
;;;; it: one net thread owns the sockets, the owner thread runs everything else as it pumps.
;;;;
;;;;   sbcl --non-interactive --load inspect/netloop-test.lisp --eval '(netloop-test:run)'
;;;;
;;;; The same file, unchanged, on SBCL and on modus: the net layer is one design on both.
;;;;   1. a 24 MB round trip through an echo server, both ends on one owner thread (a write is
;;;;      split into channel-sized commands and queued in the net thread, never waited for;
;;;;      input is delivered only while the owner pumps);
;;;;   2. end of stream reaches the other side; NET-UNLISTEN stops accepting;
;;;;   3. OWNER-CALL from a foreign thread: the value comes back, an error comes back as an
;;;;      error, and the call runs on the owner thread;
;;;;   4. the JSON-RPC server with *RPC-VIA-OWNER* (SERVE-NODE's arrangement) and the control
;;;;      socket with *CONTROL-VIA-OWNER*, asked by a client on its own thread: each request
;;;;      runs on the owner, including one that stores fresh objects into the owner's tables
;;;;      (on modus a connection thread may not); with the switch off, the same method runs on
;;;;      the connection's thread (the control: the switch is what moves it);
;;;;   5. STOP-NET closes everything.
;;;; Every thread here is started on a NAMED function with :ARGUMENTS, and what crosses between
;;;; threads goes through CL-TRANSPORT.CHAN -- the shape modus requires, used on SBCL too.
;;;; 127.0.0.1 and ephemeral ports only.
(require :asdf)
(let ((init (find-symbol "INITIALIZE-SOURCE-REGISTRY" "ASDF")))
  (when (and init (fboundp init))
    (funcall init (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
                    `(:source-registry (:tree ,(merge-pathnames "../../" here)) :inherit-configuration)))))
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus"))

(defpackage :netloop-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:node :cl-consensus.node)
                    (:sock :cl-transport.sockets) (:chan :cl-transport.chan))
  (:export #:run))
(in-package :netloop-test)

(defvar *ok* t)
(defun check (name got &optional detail)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun refused-p (port)
  (handler-case (progn (sock:tcp-close (sock:tcp-connect "127.0.0.1" port :timeout-secs 2)) nil)
    (error () t)))

(defun free-port ()
  (let ((l (sock:tcp-listen :port 0))) (prog1 (sock:tcp-listener-port l) (sock:tcp-listener-close l))))

(defun this-thread-name () (or (sb-thread:thread-name sb-thread:*current-thread*) "unnamed"))

;;; --- things a foreign thread asks the owner to do --------------------------------

(defvar *owner-table* (make-hash-table :test 'equal) "The owner's: only the owner stores here.")

(defun owner-store (key)
  "Store a FRESH list under KEY (on modus a worker may not store its objects here)."
  (setf (gethash key *owner-table*) (list key (this-thread-name) (copy-seq "fresh")))
  (hash-table-count *owner-table*))

(defun owner-fail () (error "deliberate failure"))

(defun caller-main (out)
  "A foreign thread: three owner-calls, results to OUT."
  (chan:chan-send out
                  (list (handler-case (nl:owner-call 'this-thread-name '()) (error (e) (list :err (princ-to-string e))))
                        (handler-case (nl:owner-call 'owner-store '("from-a-thread")) (error (e) (list :err (princ-to-string e))))
                        (handler-case (nl:owner-call 'owner-fail '()) (nl:owner-call-error (e) (list :owner-call-error (princ-to-string e)))))))

;;; --- an HTTP client and a control client, on their own threads ------------------

(defun %ascii (s) (map '(simple-array (unsigned-byte 8) (*)) #'char-code s))

(defun http-post (port body)
  "POST BODY to 127.0.0.1:PORT/; the response body, a string."
  (let ((ts (sock:tcp-connect "127.0.0.1" port :timeout-secs 5))
        (b (%ascii body)))
    (unwind-protect
         (progn
           (sock:tcp-write ts (%ascii (format nil "POST / HTTP/1.1~c~cHost: 127.0.0.1~c~cContent-Type: application/json~c~cContent-Length: ~d~c~cConnection: close~c~c~c~c"
                                              #\Return #\Newline #\Return #\Newline #\Return #\Newline
                                              (length b) #\Return #\Newline #\Return #\Newline #\Return #\Newline)))
           (sock:tcp-write ts b)
           (let ((acc (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
                 (deadline (+ (get-internal-real-time) (* 30 internal-time-units-per-second))))
             (loop (multiple-value-bind (octets status) (sock:tcp-read-exactly ts 1 deadline)
                     (loop for x across octets do (vector-push-extend x acc))
                     (unless (eq status :ok) (return)))
                   (multiple-value-bind (more eof) (sock:tcp-read-available ts)
                     (loop for x across more do (vector-push-extend x acc))
                     (when eof (return))))
             (let* ((text (map 'string #'code-char acc))
                    (split (search (format nil "~c~c~c~c" #\Return #\Newline #\Return #\Newline) text)))
               (if split (subseq text (+ split 4)) text))))
      (sock:tcp-close ts))))

(defun control-ask (port forms)
  "Send each string of FORMS (one per line) to the control socket; the reply lines."
  (let ((ts (sock:tcp-connect "127.0.0.1" port :timeout-secs 5)))
    (unwind-protect
         (let ((s (sock:tcp-socket-stream ts :element-type 'character)))
           (dolist (f forms) (write-string f s) (terpri s))
           (finish-output s)
           (loop repeat (length forms) collect (read-line s nil)))
      (sock:tcp-close ts))))

(defun client-main (rpc-port control-port out)
  "A client thread: JSON-RPC calls and control forms; everything it learned, to OUT."
  (flet ((safely (thunk) (handler-case (funcall thunk) (error (e) (format nil "ERR ~a" e)))))
    (chan:chan-send
     out
     (list (safely (lambda () (http-post rpc-port "{\"id\":1,\"method\":\"testwhere\",\"params\":[]}")))
           (safely (lambda () (http-post rpc-port "{\"id\":2,\"method\":\"teststore\",\"params\":[\"via-rpc\"]}")))
           (safely (lambda () (http-post rpc-port "[{\"id\":3,\"method\":\"getmempoolinfo\",\"params\":[]},{\"id\":4,\"method\":\"nosuchmethod\",\"params\":[]}]")))
           (safely (lambda () (http-post rpc-port "not json")))
           (if control-port
               (safely (lambda () (control-ask control-port '("(+ 1 2)" "(netloop-test::this-thread-name)"))))
               nil)))))

(defun await-chan (ch seconds)
  "Pump (as the owner must) until CH has a value or SECONDS pass; the value or :TIMEOUT."
  (let ((v :timeout))
    (nl:wait-until (lambda () (multiple-value-bind (x ok) (chan:chan-try-receive ch)
                                (when ok (setf v x) t)))
                   :timeout seconds :step 0.02)
    v))

;;; --- the gate ----------------------------------------------------------------------

(defun run ()
  (nl:start-net)
  (let ((owner-name (this-thread-name))
        (results (chan:make-chan :capacity (* 1024 1024) :name "netloop-test results")))
    (check "the net thread is running" (nl:net-running-p))
    ;; 1. echo, 3 MB, both ends here
    (let* ((server-saw-eof nil)
           (lport-id (multiple-value-list
                      (nl:net-listen "127.0.0.1" 0
                                     (lambda (c)
                                       (setf (nl:netconn-on-data c)
                                             (lambda (c)
                                               (let ((n (nl:conn-available c)))
                                                 (when (plusp n) (nl:conn-write c (nl:conn-read c n))))
                                               (when (nl:netconn-eof c)
                                                 (setf server-saw-eof t)
                                                 (nl:net-close c))))))))
           (port (first lport-id))
           ;; 24 MB: more than the kernel buffers of both directions, so a net thread whose
           ;; writes waited for the reader (itself) would stop here
           (n (* 24 1024 1024))
           (pattern (let ((v (make-array n :element-type '(unsigned-byte 8))))
                      (dotimes (i n v) (setf (aref v i) (mod (* i 7) 251)))))
           (c (nl:net-connect "127.0.0.1" port)))
      (check "listen on an ephemeral port" (plusp port) port)
      (nl:conn-write c pattern)
      (let* ((t0 (get-internal-real-time))
             (back (nl:conn-read c n))
             (ms (round (* 1000 (- (get-internal-real-time) t0)) internal-time-units-per-second)))
        (check "24 MB echoed back intact through one owner thread (writes never wait)" (equalp back pattern)
               (format nil "~d ms" ms)))
      ;; 2. end of stream, and unlisten
      (nl:net-close c)
      (check "closing one end is end of stream at the other" (nl:wait-until (lambda () server-saw-eof) :timeout 10))
      (nl:net-unlisten (second lport-id))
      (nl:pause-for 0.2)
      (check "NET-UNLISTEN stops accepting" (refused-p port)))
    ;; 3. owner-call from a foreign thread
    (sb-thread:make-thread #'caller-main :name "netloop-test caller" :arguments (list results))
    (let ((r (await-chan results 30)))
      (check "OWNER-CALL runs on the owner thread" (and (listp r) (equal (first r) owner-name)) (and (listp r) (first r)))
      (check "OWNER-CALL may store fresh objects into the owner's tables" (and (listp r) (eql (second r) 1)) (and (listp r) (second r)))
      (check "OWNER-CALL brings an error back as OWNER-CALL-ERROR"
             (and (listp r) (consp (third r)) (eq (first (third r)) :owner-call-error)
                  (search "deliberate failure" (second (third r))))
             (and (listp r) (third r))))
    ;; 4. JSON-RPC and the control socket, through the owner
    (node::register-methods)
    (setf (gethash "testwhere" node::*methods*) (lambda () (this-thread-name))
          (gethash "teststore" node::*methods*) (lambda (k) (owner-store k)))
    (setf node:*control-port* (free-port))
    (setf node::*rpc-via-owner* t node::*control-via-owner* t)
    (node:start-rpc-server 0 "127.0.0.1")
    (sb-thread:make-thread #'node::control-loop :name "netloop-test control")
    (let ((rpc-port node:*rpc-port*))
      (nl:pause-for 0.3)                   ; the control thread binds its port
      (sb-thread:make-thread #'client-main :name "netloop-test client"
                                           :arguments (list rpc-port node:*control-port* results))
      (let ((r (await-chan results 60)))
        (check "the client thread reported" (listp r) r)
        (when (listp r)
          (destructuring-bind (where store batch parse control) r
            (check "RPC via the owner runs on the owner thread"
                   (search (format nil "\"result\":~s" owner-name) where) where)
            (check "RPC via the owner may store into the owner's tables"
                   (and (search "\"result\":2" store) (gethash "via-rpc" *owner-table*)) store)
            (check "a batch, and an unknown method, through the owner"
                   (and (search "\"id\":3" batch) (search "\"id\":4" batch) (search "-32601" batch)) batch)
            (check "a parse error through the owner" (search "-32700" parse) parse)
            (check "the control socket evaluates on the owner thread"
                   (equal control (list "3" (format nil "~s" owner-name))) control))))
      ;; the control: the switch is what moves the work
      (setf node::*rpc-via-owner* nil)
      (sb-thread:make-thread #'client-main :name "netloop-test client 2"
                                           :arguments (list rpc-port nil results))
      (let ((r (await-chan results 60)))
        (check "with *RPC-VIA-OWNER* off, the method runs on the connection's thread instead"
               (and (listp r) (stringp (first r)) (search "\"result\":" (first r))
                    (not (search (format nil "\"result\":~s" owner-name) (first r))))
               (and (listp r) (first r))))
      (node:stop)
      (check "STOP leaves the RPC port closed" (refused-p rpc-port))))
  ;; 5. stop-net
  (let* ((port (nl:net-listen "127.0.0.1" 0 (lambda (c) (nl:net-close c)))))
    (nl:stop-net)
    (check "STOP-NET ends the net thread" (not (nl:net-running-p)))
    (check "STOP-NET closes its listeners" (refused-p port)))
  *ok*)
