;;;; inspect/socks-test.lisp — outbound peers through a SOCKS5 proxy (:socks5, :tor, .onion),
;;;; dialled by the net thread, against a FAKE proxy and FAKE bitcoin peers on 127.0.0.1.
;;;;
;;;;   sbcl --non-interactive --load inspect/socks-test.lisp --eval '(socks-test:run)'
;;;;
;;;; The same file, unchanged, on SBCL and on modus.  Nothing here reaches Tor or the Bitcoin
;;;; network: the "proxy" is a listener of this process's own net layer, on 127.0.0.1 and an
;;;; ephemeral port, that speaks the server side of SOCKS5 (RFC 1928 + 1929) and maps the
;;;; target NAMES it is asked for to local fake peers -- so a name is never resolved here
;;;; (they are .example names and .onion names, which would not resolve).  How it answers is
;;;; chosen by the target name: live-* / split-* (a fake peer; split-* gets its reply as a
;;;; domain-name reply in two pieces), pruned.example, dead.example (routed to a port
;;;; nothing listens on), refuse.example (reply 2), silent.example (never replies),
;;;; eager.example (reply and five bytes of data in one write), anything else (reply 4).
;;;; Whole proxies can also be SILENT, require credentials, or reject them.
;;;; Checked:
;;;;   1. the net thread's SOCKS5 client: data arriving with the reply, every failure reply,
;;;;      a silent target and a silent proxy (in the dial's timeout), a dead proxy, and
;;;;      username/password both ways;
;;;;   2. DIAL-BATCH (CONNECT-PARALLEL) over :SOCKS5: every candidate in flight at once, the
;;;;      live ones come back in about ONE timeout, a LAN candidate goes direct, and a
;;;;      returned peer's messages run its handlers;
;;;;   3. :TOR and .onion: an onion-named candidate reaches a fake peer through the Tor proxy
;;;;      (P:*TOR-PROXY*), each dial with credentials of its own (stream isolation);
;;;;   4. the peer manager's onion top-up: started and stepped from an owner task without the
;;;;      owner ever waiting on it (the gaps between its pumps stay short), and it keeps the
;;;;      live onion peer.
(require :asdf)
(let ((init (find-symbol "INITIALIZE-SOURCE-REGISTRY" "ASDF")))
  (when (and init (fboundp init))
    (funcall init (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
                    `(:source-registry (:tree ,(merge-pathnames "../../" here)) :inherit-configuration)))))
(handler-bind ((warning #'muffle-warning)) (asdf:load-system "cl-consensus"))

(defpackage :socks-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:node :cl-consensus.node)
                    (:p :cl-consensus.peer) (:d :cl-consensus.discovery)
                    (:onion :cl-consensus.onion) (:w :cl-consensus.wire)
                    (:tr :cl-transport))
  (:export #:run))
(in-package :socks-test)

(defvar *ok* t)
(defvar *checks* 0)
(defun check (name got &optional detail)
  (incf *checks*)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun now-s () (/ (get-internal-real-time) internal-time-units-per-second))

(defun octets (&rest xs)
  (let ((v (make-array (loop for x in xs sum (if (integerp x) 1 (length x)))
                       :element-type '(unsigned-byte 8)))
        (i 0))
    (dolist (x xs v)
      (if (integerp x)
          (progn (setf (aref v i) x) (incf i))
          (loop for b across x do (setf (aref v i) (if (characterp b) (char-code b) b)) (incf i))))))

(defun bytes->string (v) (map 'string #'code-char v))

;;; --- fake bitcoin peers (as in discovery-test) ---------------------------------------

(defvar *listeners* '())
(defvar *inbound* '())
(defvar *held* '() "Connections the fakes hold and must close at the end.")

(defun fake-peer (services)
  (multiple-value-bind (port id)
      (nl:net-listen "127.0.0.1" 0
                     (lambda (nc)
                       (p:accept-netconn
                        nc (lambda (peer)
                             (push peer *inbound*)
                             (p:on peer "getaddr"
                                   (lambda (pr payload) (declare (ignore payload))
                                     (p:send pr "addrv2"
                                             (p:build-addrv2-message
                                              (list (list w:+services-network+ 1 (vector 127 0 0 1) 1111)))))))
                        :services services :start-height 100)))
    (push id *listeners*)
    port))

(defun live-peer () (fake-peer (logior w:+services-network+ w:+services-witness+)))
(defun pruned-peer () (fake-peer w:+services-witness+))

(defun refused-port ()
  (let ((l (cl-transport.sockets:tcp-listen :port 0)))
    (prog1 (cl-transport.sockets:tcp-listener-port l) (cl-transport.sockets:tcp-listener-close l))))

;;; --- the fake SOCKS5 proxy -------------------------------------------------------------

(defvar *routes* (make-hash-table :test 'equal) "target name -> local port of a fake peer")
(defvar *seen* '() "(proxy-mode name port user pass) of every CONNECT request, newest first.")
(defvar *upstreams* '() "(client upstream name) waiting for the upstream connect.")
(defvar *delayed* '() "(due client bytes): reply pieces still to send.")
(defvar *silent* '() "More target names the proxy never answers.")

(defun proxy-reply (client rep &key name)
  "A SOCKS5 reply: IPv4 bound address, or (NAME) a domain-name one sent in two pieces."
  (if name
      (let ((r (octets 5 rep 0 3 (length name) name 0 80)))
        (nl:conn-write client (subseq r 0 3))
        (push (list (+ (now-s) 0.05) client (subseq r 3)) *delayed*))
      (nl:conn-write client (octets 5 rep 0 1 127 0 0 1 0 80))))

(defun splice (a b)
  "Forward every byte between connections A and B; either's EOF closes the other."
  (flet ((fwd (from to)
           (lambda (c)
             (declare (ignore c))
             (let ((n (nl:conn-available from)))
               (when (plusp n) (nl:conn-write to (nl:conn-read from n))))
             (when (nl:netconn-eof from) (nl:net-close to)))))
    (setf (nl:netconn-on-data a) (fwd a b) (nl:netconn-on-data b) (fwd b a))
    (nl:conn-kick a) (nl:conn-kick b)))

(defun %request (mode client name port user pass)
  (push (list mode name port user pass) *seen*)
  (let ((route (gethash name *routes*)))
    (cond ((or (string= name "silent.example") (member name *silent* :test #'string=))
           (push client *held*))                                        ; never answers
          ((string= name "refuse.example") (proxy-reply client 2) (nl:net-close client))
          ((string= name "eager.example")
           (nl:conn-write client (octets 5 0 0 1 127 0 0 1 0 80 "HELLO"))
           (push client *held*))
          (route
           (setf (nl:netconn-on-data client) nil)
           (push (list client (nl:net-connect-start "127.0.0.1" route :timeout 2) name) *upstreams*))
          (t (proxy-reply client 4) (nl:net-close client)))))

(defun proxy-on-data (mode)
  "The server side of SOCKS5 for one client connection, run as its input arrives."
  (let ((state :greet) (user nil) (pass nil))
    (lambda (c)
      (loop
        (let ((n (nl:conn-available c)))
          (flet ((need (k) (< n k)) (peek (i) (nl:conn-peek c i)))
            (ecase state
              (:greet
               (when (or (need 2) (need (+ 2 (peek 1)))) (return))
               (let* ((m (nl:conn-read c (+ 2 (peek 1))))
                      (methods (coerce (subseq m 2) 'list))
                      (choice (case mode
                                ((:auth-required :auth-reject) (if (member 2 methods) 2 #xFF))
                                (t (cond ((member 2 methods) 2) ((member 0 methods) 0) (t #xFF))))))
                 (nl:conn-write c (octets 5 choice))
                 (case choice
                   (2 (setf state :auth))
                   (0 (setf state :request))
                   (t (nl:net-close c) (return)))))
              (:auth
               (when (or (need 2) (need (+ 3 (peek 1))) (need (+ 3 (peek 1) (peek (+ 2 (peek 1))))))
                 (return))
               (let* ((ul (peek 1)) (pl (peek (+ 2 ul))) (m (nl:conn-read c (+ 3 ul pl))))
                 (setf user (bytes->string (subseq m 2 (+ 2 ul)))
                       pass (bytes->string (subseq m (+ 3 ul))))
                 (cond ((eq mode :auth-reject) (nl:conn-write c (octets 1 1)) (nl:net-close c) (return))
                       (t (nl:conn-write c (octets 1 0)) (setf state :request)))))
              (:request
               (when (need 5) (return))
               (let ((len (ecase (peek 3) (1 10) (3 (+ 7 (peek 4))))))
                 (when (need len) (return))
                 (let* ((m (nl:conn-read c len))
                        (name (if (= (aref m 3) 1)
                                  (format nil "~{~d~^.~}" (coerce (subseq m 4 8) 'list))
                                  (bytes->string (subseq m 5 (+ 5 (aref m 4))))))
                        (port (+ (* 256 (aref m (- len 2))) (aref m (- len 1)))))
                   (setf state :done)
                   (%request mode c name port user pass)
                   (return))))
              (:done (return)))))))))

(defun fake-proxy (&optional (mode :ok))
  "A fake SOCKS5 proxy on 127.0.0.1: its port.  MODE :OK, :SILENT (accepts, never answers),
   :AUTH-REQUIRED (only username/password), :AUTH-REJECT (asks for it, then refuses)."
  (multiple-value-bind (port id)
      (nl:net-listen "127.0.0.1" 0
                     (lambda (nc)
                       (if (eq mode :silent)
                           (push nc *held*)
                           (progn (setf (nl:netconn-on-data nc) (proxy-on-data mode))
                                  (push nc *held*)
                                  (nl:conn-kick nc)))))
    (push id *listeners*)
    port))

(defun proxy-tick ()
  "An owner task: finish the proxy's upstream connects and send its delayed reply pieces."
  (let ((now (now-s)))
    (setf *delayed*
          (remove-if (lambda (e) (when (>= now (first e)) (nl:conn-write (second e) (third e)) t))
                     *delayed*))
    (setf *upstreams*
          (remove-if (lambda (e)
                       (destructuring-bind (client up name) e
                         (case (nl:netconn-state up)
                           (:open (push up *held*)
                                  (if (and (> (length name) 6) (string= "split-" name :end2 6))
                                      (proxy-reply client 0 :name name)
                                      (proxy-reply client 0))
                                  (splice client up) t)
                           (:failed (proxy-reply client 5) (nl:net-close client) t)
                           (t nil))))
                     *upstreams*))))

(defun close-fakes ()
  (dolist (id *listeners*) (nl:net-unlisten id))
  (dolist (pr *inbound*) (ignore-errors (p:disconnect pr)))
  (dolist (c *held*) (ignore-errors (nl:net-close c)))
  (dolist (e *upstreams*) (ignore-errors (nl:net-close (first e))) (ignore-errors (nl:net-close (second e))))
  (setf *listeners* '() *inbound* '() *held* '() *upstreams* '() *delayed* '() *seen* '())
  (clrhash *routes*)
  (nl:pause-for 0.2))

(defun proxy (port) (list "127.0.0.1" port))

(defun dial-result (name port proxy &key (timeout 2) user pass)
  "Dial NAME:PORT through PROXY with the net layer alone: (values state error seconds conn)."
  (let* ((t0 (now-s))
         (c (nl:net-connect-start name port :timeout timeout
                                             :proxy (append proxy (list user pass)))))
    (nl:pump-until (lambda () (not (eq (nl:netconn-state c) :connecting))) :timeout (+ timeout 5))
    (values (nl:netconn-state c) (nl:netconn-error c) (- (now-s) t0) c)))

(defun failed-with (name port proxy text &rest keys)
  (multiple-value-bind (state err dt) (apply #'dial-result name port proxy keys)
    (check (format nil "~a: fails with ~s" name text)
           (and (eq state :failed) err (search text err))
           (format nil "~a ~s in ~,2fs" state err dt))
    dt))

;;; --- 1. the net thread's SOCKS5 client ---------------------------------------------------

(defun test-client ()
  (format t "~&-- 1. the net thread's SOCKS5 client~%")
  (let ((px (proxy (fake-proxy))) (dead (refused-port)))
    (setf (gethash "dead.example" *routes*) dead)
    (multiple-value-bind (state err dt c) (dial-result "eager.example" 7 px)
      (check "a CONNECT through the proxy opens the connection" (eq state :open)
             (format nil "~a ~@[~a ~]in ~,2fs" state err dt))
      (check "data that came with the reply is the connection's first input"
             (and (eq state :open) (equalp (ignore-errors (let ((nl:*conn-deadline* (+ (get-internal-real-time)
                                                                                        (* 3 internal-time-units-per-second))))
                                                            (nl:conn-read c 5)))
                                           (octets "HELLO"))))
      (check "the proxy was asked for the NAME (it resolves it, not we)"
             (equal (subseq (first *seen*) 1 3) '("eager.example" 7)))
      (nl:net-close c))
    (failed-with "refuse.example" 8333 px "not allowed")
    (failed-with "nowhere.example" 8333 px "host unreachable")
    (failed-with "dead.example" 8333 px "connection refused")
    (let ((dt (failed-with "silent.example" 8333 px "timed out" :timeout 1)))
      (check "a silent target fails in the dial's timeout" (< dt 3) (format nil "~,2fs" dt)))
    (let ((dt (failed-with "live.example" 8333 (proxy (fake-proxy :silent)) "timed out" :timeout 1)))
      (check "a silent proxy fails in the dial's timeout" (< dt 3) (format nil "~,2fs" dt)))
    (failed-with "live.example" 8333 (proxy dead) "refused")
    (let ((ap (proxy (fake-proxy :auth-required))))
      (failed-with "eager.example" 7 ap "none of our authentication methods")
      (multiple-value-bind (state err) (dial-result "eager.example" 7 ap :user "alice" :pass "s3cret")
        (check "username/password: accepted" (eq state :open) err)
        (check "the proxy got the credentials"
               (equal (subseq (first *seen*) 3) '("alice" "s3cret")))))
    (failed-with "eager.example" 7 (proxy (fake-proxy :auth-reject)) "rejected the username/password"
                 :user "alice" :pass "wrong"))
  (close-fakes))

;;; --- 2. DIAL-BATCH over :socks5 ----------------------------------------------------------

(defun test-batch ()
  (format t "~&-- 2. a dial batch over :socks5, every candidate in flight at once~%")
  (let* ((live (loop repeat 3 collect (live-peer)))
         (lan (live-peer))
         (px (fake-proxy))
         (p:*peer-transport* :socks5)
         (tr:*socks-proxy* (cons "127.0.0.1" px)))
    (setf (gethash "live-a.example" *routes*) (first live)
          (gethash "live-b.example" *routes*) (second live)
          (gethash "split-c.example" *routes*) (third live)
          (gethash "pruned.example" *routes*) (pruned-peer)
          (gethash "dead.example" *routes*) (refused-port))
    (let* ((names '("silent.example" "live-a.example" "pruned.example" "dead.example"
                    "refuse.example" "split-c.example" "nowhere.example" "silent.example"
                    "live-b.example"))
           (cands (append (mapcar (lambda (n) (cons n 8333)) names) (list (cons "127.0.0.1" lan))))
           (timeout 2) (t0 (now-s))
           (got (d:connect-parallel cands :timeout timeout))
           (dt (- (now-s) t0)))
      (format t "  ~d candidates (3 live through the proxy, 1 LAN, 6 duds), timeout ~ds: ~d live in ~,2fs~%"
              (length cands) timeout (length got) dt)
      (check "exactly the live peers come back"
             (equal (sort (mapcar #'p:peer-host got) #'string<)
                    '("127.0.0.1" "live-a.example" "live-b.example" "split-c.example"))
             (format nil "~a" (mapcar #'p:peer-host got)))
      (check "live NODE_NETWORK peers at the fakes' height"
             (every (lambda (pr) (and (p:peer-alive-p pr) (= (p:peer-height pr) 100)
                                      (logtest (p:peer-services pr) w:+services-network+)))
                    got))
      (check "in about one timeout window, not one per dud" (< dt (+ timeout 3))
             (format nil "~,2fs; serially at least ~ds" dt (* 2 timeout)))
      (check "every proxied candidate was asked of the proxy by name, the LAN one never"
             (equal (sort (remove-duplicates (mapcar #'second *seen*) :test #'string=) #'string<)
                    (sort (remove-duplicates (copy-list names) :test #'string=) #'string<))
             (format nil "~a" (mapcar #'second *seen*)))
      (let ((pr (find "split-c.example" got :key #'p:peer-host :test #'string=)) (heard '()))
        (when pr
          (p:enable-discovery pr (lambda (x) (push x heard)))
          (check "a proxied peer's messages run its handlers (getaddr -> addrv2)"
                 (nl:wait-until (lambda () heard) :timeout 5) (format nil "~a" heard))))
      (mapc #'p:disconnect got)))
  (close-fakes))

;;; --- 3. :tor and .onion ------------------------------------------------------------------

(defun random-onion ()
  (let ((k (make-array 32 :element-type '(unsigned-byte 8))))
    (dotimes (i 32 (onion:pubkey->onion k)) (setf (aref k i) (random 256)))))

(defun test-tor ()
  (format t "~&-- 3. :tor and .onion through the Tor proxy~%")
  (let* ((on (random-onion)) (live (live-peer)) (px (fake-proxy))
         (p:*tor-proxy* (cons "127.0.0.1" px))
         (p:*peer-transport* :direct))
    (setf (gethash on *routes*) live (gethash "live-a.example" *routes*) (live-peer))
    (check "the node can reach Tor" (p:tor-available-p))
    (let ((pr (ignore-errors (p:connect-peer on :port 8333 :timeout 3))))
      (check "an onion peer is reached through the Tor proxy, with :DIRECT as the transport"
             (and pr (p:peer-alive-p pr) (string= (p:peer-host pr) on))
             (and pr (p:peer-subver pr)))
      (when pr (p:disconnect pr)))
    (let* ((p:*peer-transport* :tor)
           (b (d:start-dial-batch (list (cons on 8333) (cons "live-a.example" 8333) (cons on 8333))
                                  :timeout 3)))
      (nl:pump-until (lambda () (d:dial-batch-step b)) :timeout 15)
      (let ((got (d:dial-batch-live b)))
        (check ":tor: a clearnet name and the onion, together, in one batch"
               (= (length got) 3) (format nil "~a" (mapcar #'p:peer-host got)))
        (mapc #'p:disconnect got)))
    (let ((creds (mapcar (lambda (s) (cons (fourth s) (fifth s))) *seen*)))
      (check "every Tor dial offered credentials of its own (stream isolation)"
             (and (= (length creds) 4) (every #'car creds)
                  (= (length (remove-duplicates creds :test #'equal)) 4))
             (format nil "~a" creds)))
    (let ((p:*tor-isolate* nil) (n (length *seen*)))
      (let ((pr (ignore-errors (p:connect-peer on :port 8333 :timeout 3))))
        (check "with *TOR-ISOLATE* off, no credentials" (and pr (= (length *seen*) (1+ n))
                                                              (null (fourth (first *seen*)))))
        (when pr (p:disconnect pr)))))
  (close-fakes))

;;; --- 4. the peer manager's onion top-up ----------------------------------------------------

(defun test-onion-topup ()
  (format t "~&-- 4. the peer manager's onion top-up does not hold the owner~%")
  (let* ((slow (random-onion)) (good (random-onion)) (live (live-peer)) (px (fake-proxy))
         (p:*tor-proxy* (cons "127.0.0.1" px))
         (node:*onion-target* 1)
         (node:*onion-dial-timeout* 2)
         (d:*dns-seeds* '())
         (*silent* (list slow)))          ; SLOW's dial takes its whole timeout
    (setf (gethash good *routes*) live)
    (clrhash onion:*tor-directory*)
    (onion:tordir-add slow 8333) (onion:tordir-add good 8333)
    ;; no automatic top-up: this thread runs the one under test itself, and times it
    (let ((m (node:start-peer-manager nil :target 0 :poll 1000 :first-delay 1000 :dns nil)))
      (setf (node::pman-next m) 0)
      (let* ((t0 (now-s)) (tick (progn (node::%peer-manager-tick) (- (now-s) t0))))
        (check "a top-up starts the onion dials and returns at once"
               (and (node::pman-onion m) (< tick 0.5))
               (format nil "the tick took ~,3fs" tick)))
      (let* ((t0 (now-s))
             (got (nl:wait-until (lambda () (some #'node::%onion-peer-p (node:extra-peers))) :timeout 15))
             (dt (- (now-s) t0)))
        (check "the onion peers come in as the owner pumps" got
               (format nil "~a after ~,2fs" (mapcar #'p:peer-host (node:extra-peers)) dt))
        (check "the live one, only one kept (target 1), once the slow dial gave up"
               (and (equal (mapcar #'p:peer-host (node:extra-peers)) (list good))
                    (null (node::pman-onion m))
                    (>= dt 1.5))
               (format nil "~,2fs" dt)))
      (node:stop-peer-manager))
    (mapc #'p:disconnect (node:extra-peers))
    (setf node::*extra-peers* '())
    (clrhash onion:*tor-directory*))
  (close-fakes))

(defun run ()
  (setf *ok* t *checks* 0)
  (format t "~&== socks-test (~a) ==~%" (lisp-implementation-type))
  (nl:start-net)
  (nl:add-owner-task 'fake-proxy 'proxy-tick :interval 0.01)
  (unwind-protect
       (progn (test-client)
              (test-batch)
              (test-tor)
              (test-onion-topup))
    (ignore-errors (node:stop-peer-manager))
    (nl:remove-owner-task 'fake-proxy)
    (close-fakes)
    (nl:stop-net))
  (format t "~&== socks-test: ~d checks, ~:[FAIL~;PASS~] ==~%" *checks* *ok*)
  *ok*)
