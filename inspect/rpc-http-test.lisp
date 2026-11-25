;;;; inspect/rpc-http-test.lisp — the JSON-RPC server over real HTTP, against clients
;;;; that are not ours (curl, Python's http.client), plus the control socket.
;;;;
;;;;   sbcl --non-interactive --load inspect/rpc-http-test.lisp --eval '(rpc-http-test:run)'
;;;;
;;;; 127.0.0.1 and ephemeral ports only; STOP is checked to leave nothing listening.
(require :asdf)
;; (modus's ASDF has no INITIALIZE-SOURCE-REGISTRY: there the caller sets up the registry)
(let ((init (find-symbol "INITIALIZE-SOURCE-REGISTRY" "ASDF")))
  (when (and init (fboundp init))
    (funcall init (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
                    `(:source-registry (:tree ,(merge-pathnames "../../" here)) :inherit-configuration)))))
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus"))

(defpackage :rpc-http-test
  (:use :cl)
  (:local-nicknames (:node :cl-consensus.node) (:sock :cl-transport.sockets))
  (:export #:run))
(in-package :rpc-http-test)

(defvar *ok* t)
(defun check (name got &optional detail)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun program (prog args)
  (handler-case (with-output-to-string (o) (sb-ext:run-program prog args :search t :output o :error nil))
    (error () nil)))

(defun free-port ()
  (let ((l (sock:tcp-listen :port 0))) (prog1 (sock:tcp-listener-port l) (sock:tcp-listener-close l))))

(defun refused-p (port)
  (handler-case (progn (sock:tcp-close (sock:tcp-connect "127.0.0.1" port :timeout-secs 2)) nil)
    (error () t)))

(defun run ()
  (setf node:*control-port* (free-port))
  (node:start :rpc-port 0 :rpc-host "127.0.0.1" :load-chain nil)
  (let ((port node:*rpc-port*))
    (check "RPC bound an ephemeral port" (plusp port) port)
    (let ((out (program "curl" (list "-sS" "-H" "Content-Type: application/json" "-w" "|%{http_code}|%{content_type}"
                                     "--data-binary" "{\"jsonrpc\":\"1.0\",\"id\":7,\"method\":\"getmempoolinfo\",\"params\":[]}"
                                     (format nil "http://127.0.0.1:~d/" port)))))
      (check "curl: a JSON-RPC call answers 200 application/json with its id"
             (and out (search "\"id\":7" out) (search "|200|application/json" out) (search "\"result\"" out)) out))
    (let ((out (program "python3"
                        (list "-I" "-c"
                              (format nil "
import http.client, json
c = http.client.HTTPConnection('127.0.0.1', ~d, timeout=10)
c.request('POST', '/', body=json.dumps([{'id':1,'method':'getmempoolinfo','params':[]},{'id':2,'method':'nosuchmethod','params':[]}]))
r = c.getresponse(); b = json.loads(r.read())
c = http.client.HTTPConnection('127.0.0.1', ~d, timeout=10)
c.request('POST', '/', body='not json'); r2 = c.getresponse(); b2 = json.loads(r2.read())
print(r.status, r.getheader('Content-Type'), [x['id'] for x in b], b[0]['error'] is None, b[1]['error'] is not None, r2.status, b2['error']['code'])
" port port)))))
      (check "python: a batch, an unknown method, a parse error"
             (and out (search "200 application/json [1, 2] True True 200 -32700" out)) out))
    ;; the control socket: forms in, printed results out, over a character stream
    (let ((ts (sock:tcp-connect "127.0.0.1" node:*control-port*)))
      (unwind-protect
           (let ((s (sock:tcp-socket-stream ts :element-type 'character)))
             (format s "(+ 1 2)~%(string-upcase \"ok\")~%") (finish-output s)
             (let ((a (read-line s nil)) (b (read-line s nil)))
               (check "control socket evaluates forms" (and (equal a "3") (equal b "\"OK\"")) (list a b))))
        (sock:tcp-close ts)))
    (node:stop)
    (check "STOP leaves the RPC port closed" (refused-p port))
    (check "*ACCEPTOR* is NIL after STOP" (null cl-consensus.node::*acceptor*))
    (check "usocket and hunchentoot are not loaded"
           (not (or (find-package "USOCKET") (find-package "HUNCHENTOOT")))))
  *ok*)
