;;;; inspect/discovery-test.lisp — peer discovery and the peer manager, with no threads of
;;;; their own, against FAKE bitcoin peers on 127.0.0.1.
;;;;
;;;;   bin/test runs this gate with the others.  Alone, in an image:
;;;;     (asdf:load-system "cl-consensus/test") (discovery-test:run)
;;;;
;;;; The same file, unchanged, on SBCL and on modus.  Every fake peer is a listener of this
;;;; process's own net layer (one net thread; this thread, the owner, runs their handlers as
;;;; it pumps), on 127.0.0.1 and an ephemeral port:
;;;;   - LIVE: a real inbound handshake (P:ACCEPT-NETCONN) advertising NODE_NETWORK, which
;;;;     answers getaddr with an addrv2 of other fake peers;
;;;;   - PRUNED: a real handshake without NODE_NETWORK (the dial must drop it);
;;;;   - REFUSED: a port nothing listens on;
;;;;   - SILENT: accepts the connection and never says a word (the handshake must time out);
;;;;   - BLACKHOLE: a listener whose accept queue is full, so the SYN is not answered (the
;;;;     connect itself waits; however the kernel takes it, the dial must end in time).
;;;; Checked:
;;;;   1. CONNECT-PARALLEL over all of them at once returns exactly the live peers, in about
;;;;      ONE timeout -- not one per dud -- and closes the connections it gave up on;
;;;;   2. CONNECT-N-PARALLEL draws batches from an address pool until it has N, and closes
;;;;      the surplus;
;;;;   3. the PEER MANAGER, an owner task: bootstraps from a peer's getaddr reply, tops the
;;;;      pool up to its target while this thread does nothing but pump, and tops it up
;;;;      again when a peer dies.  DNS is stubbed out (no test resolves a name).
(defpackage :discovery-test
  (:use :cl)
  (:local-nicknames (:nl :cl-consensus.netloop) (:node :cl-consensus.node)
                    (:p :cl-consensus.peer) (:d :cl-consensus.discovery)
                    (:am :cl-consensus.addrman) (:w :cl-consensus.wire))
  (:export #:run))
(in-package :discovery-test)

(defvar *ok* t)
(defun check (name got &optional detail)
  (format t "  ~:[FAIL~;PASS~] ~a~@[ — ~a~]~%" got name detail) (finish-output)
  (unless got (setf *ok* nil)))

(defun now-s () (/ (get-internal-real-time) internal-time-units-per-second))

;;; --- the fake peers ----------------------------------------------------------------

(defvar *listeners* '() "Listener ids, to close at the end.")
(defvar *inbound* '() "Every inbound peer a fake LIVE/PRUNED peer completed a handshake with.")
(defvar *silent-conns* '() "The connections the SILENT peers accepted.")
(defvar *gossip* '() "(host . port)s a LIVE peer's getaddr reply lists.")

(defun %addrv2-entries (pairs)
  (mapcar (lambda (hp) (list w:+services-network+ 1 (vector 127 0 0 1) (cdr hp))) pairs))

(defun fake-peer (services)
  "Listen as a fake bitcoin peer advertising SERVICES; its port."
  (multiple-value-bind (port id)
      (nl:net-listen "127.0.0.1" 0
                     (lambda (nc)
                       (p:accept-netconn
                        nc (lambda (peer)
                             (push peer *inbound*)
                             (p:on peer "getaddr"
                                   (lambda (pr payload) (declare (ignore payload))
                                     (p:send pr "addrv2" (p:build-addrv2-message
                                                          (%addrv2-entries *gossip*))))))
                        :services services :start-height 100)))
    (push id *listeners*)
    port))

(defun live-peer () (fake-peer (logior w:+services-network+ w:+services-witness+)))
(defun pruned-peer () (fake-peer w:+services-witness+))

(defun silent-peer ()
  (multiple-value-bind (port id)
      (nl:net-listen "127.0.0.1" 0 (lambda (nc) (push nc *silent-conns*)))   ; never answers
    (push id *listeners*)
    port))

(defvar *refused* 0 "The last port REFUSED-PORT answered or passed over.")
(defun refused-port ()
  "A port nothing listens on, another one each time, and that nothing will: a low one, which no listener is given
   that asks for any (one bound and closed again may be the next listener's, here or in another process)."
  (loop
    (let ((c (nl:net-connect-start "127.0.0.1" (incf *refused*) :timeout 2)))
      (nl:wait-until (lambda () (member (nl:netconn-state c) '(:open :failed))) :timeout 3)
      (let ((state (nl:netconn-state c)))
        (ignore-errors (nl:net-close c))
        (when (eq state :failed) (return *refused*))))))

(defvar *blackhole* nil "(listener . filler-conns) of the BLACKHOLE peer.")

(defun blackhole-peer ()
  "A listener with a backlog of 0 that never accepts, its queue filled by two connections
   of our own: a further SYN goes unanswered.  Its port."
  (let ((l (cl-transport.sockets:tcp-listen :port 0 :backlog 0)))
    (let* ((port (cl-transport.sockets:tcp-listener-port l))
           (fill (list (nl:net-connect-start "127.0.0.1" port :timeout 1)
                       (nl:net-connect-start "127.0.0.1" port :timeout 1))))
      (nl:pause-for 1.2)
      (setf *blackhole* (cons l fill))
      port)))

(defun close-fakes ()
  (dolist (id *listeners*) (nl:net-unlisten id))
  (dolist (pr *inbound*) (ignore-errors (p:disconnect pr)))
  (dolist (c *silent-conns*) (ignore-errors (nl:net-close c)))
  (when *blackhole*
    (dolist (c (cdr *blackhole*)) (ignore-errors (nl:net-close c)))
    (cl-transport.sockets:tcp-listener-close (car *blackhole*)))
  (setf *listeners* '() *inbound* '() *silent-conns* '() *blackhole* nil)
  (nl:pause-for 0.2))

(defun hp (port) (cons "127.0.0.1" port))
(defun ports-of (peers) (sort (mapcar #'p:peer-port peers) #'<))

;;; --- 1. connect-parallel ------------------------------------------------------------

(defun test-connect-parallel ()
  (format t "~&-- 1. connect-parallel: every candidate at once~%")
  (let* ((live (loop repeat 3 collect (live-peer)))
         (pruned (pruned-peer))
         (refused (loop repeat 2 collect (refused-port)))
         (silent (loop repeat 4 collect (silent-peer)))
         (hole (blackhole-peer))
         (cands (mapcar #'hp (append (list (first silent) pruned (first refused))
                                     (list (first live))
                                     (rest silent) (rest refused)
                                     (list hole) (rest live))))
         (timeout 2)
         (t0 (now-s))
         (got (d:connect-parallel cands :timeout timeout))
         (dt (- (now-s) t0)))
    (format t "  ~d candidates (3 live, 1 pruned, 2 refused, 4 silent, 1 blackhole), timeout ~ds: ~d live in ~,2fs~%"
            (length cands) timeout (length got) dt)
    (check "exactly the live peers come back" (equal (ports-of got) (sort (copy-list live) #'<))
           (format nil "~a" (ports-of got)))
    (check "they are live peers with NODE_NETWORK"
           (every (lambda (pr) (and (p:peer-alive-p pr)
                                    (logtest (p:peer-services pr) w:+services-network+)
                                    (= (p:peer-height pr) 100)))
                  got))
    ;; serial dialing would pay a timeout per silent peer (4 x 2s) and the blackhole's
    (check "in about one timeout window, not one per dud" (< dt (+ timeout 3))
           (format nil "~,2fs; serially at least ~ds" dt (* 5 timeout)))
    (check "a silent peer's connection was closed by the dialer"
           (nl:wait-until (lambda () (and (= (length *silent-conns*) 4)
                                          (every #'nl:netconn-eof *silent-conns*)))
                          :timeout 5)
           (format nil "~d accepted" (length *silent-conns*)))
    (check "the pruned peer was handshaken and dropped"
           (nl:wait-until (lambda () (= (length *inbound*) 4)) :timeout 5)
           (format nil "~d inbound handshakes" (length *inbound*)))
    ;; the read loop runs: a getaddr is answered with the gossip list
    (setf *gossip* (list (hp 1111) (hp 2222)))
    (let ((heard '()))
      (p:enable-discovery (first got) (lambda (x) (push x heard)))
      (check "a returned peer's read loop runs (getaddr -> addrv2)"
             (nl:wait-until (lambda () (= (length heard) 2)) :timeout 5)
             (format nil "~a" heard)))
    (mapc #'p:disconnect got)
    (close-fakes)))

;;; --- 2. connect-n-parallel ----------------------------------------------------------

(defun test-connect-n-parallel ()
  (format t "~&-- 2. connect-n-parallel: batches from an address pool until N~%")
  (let* ((am (am:make-addrman))
         (live (loop repeat 4 collect (live-peer)))
         (duds (append (loop repeat 3 collect (refused-port)) (loop repeat 2 collect (silent-peer)))))
    ;; addrman hands out the freshest first: interleave so the first batch is mostly duds
    (dolist (port (list (first live) (second live) (third live) (fourth live)
                        (first duds) (second duds) (third duds) (fourth duds) (fifth duds)))
      (am:addrman-add am "127.0.0.1" port))
    (let* ((t0 (now-s))
           (got (d:connect-n-parallel 2 :am am :timeout 2 :batch 3 :max-rounds 4))
           (dt (- (now-s) t0)))
      (format t "  N=2, batch 3, 5 duds then 4 live: ~d peers in ~,2fs, ~d addresses left~%"
              (length got) dt (am:addrman-size am))
      (check "N live peers" (and (= (length got) 2) (every #'p:peer-alive-p got)))
      (check "only live fakes" (subsetp (ports-of got) live))
      (check "drawn in batches: more than one round was needed" (< (am:addrman-size am) 6)
             (format nil "~d untried" (am:addrman-size am)))
      (check "surplus connections closed (the fakes see at most N stay up)"
             (nl:wait-until (lambda () (<= (count-if #'p:peer-alive-p *inbound*) 2)) :timeout 5)
             (format nil "~d inbound alive" (count-if #'p:peer-alive-p *inbound*)))
      (mapc #'p:disconnect got))
    (close-fakes)))

;;; --- 3. the peer manager ---------------------------------------------------------------

(defun no-dns (&rest args) (declare (ignore args)) (error "the test resolved a DNS name"))

(defun test-peer-manager ()
  (format t "~&-- 3. the peer manager, an owner task~%")
  (let* ((boot-port (live-peer))
         (live (loop repeat 4 collect (live-peer)))
         (duds (list (refused-port) (silent-peer) (pruned-peer)))
         (bootstrap (p:connect-peer "127.0.0.1" :port boot-port :timeout 5))
         (am:*addrman* (am:make-addrman))
         (d:*dns-seeds* '()))
    (setf *gossip* (mapcar #'hp (append duds live)))
    (let ((m (node:start-peer-manager bootstrap :target 3 :poll 1 :first-delay 0.3 :dns nil)))
      (check "starting it returns at once, with no thread of its own"
             (and m (eq node:*peer-manager* m)))
      ;; this thread only pumps: the manager does its work from inside the pump
      (let* ((t0 (now-s))
             (full (nl:wait-until (lambda () (= (length (node:extra-peers)) 3)) :timeout 20))
             (dt (- (now-s) t0)))
        (check "it fills the pool from the bootstrap peer's gossip" full
               (format nil "~d peers after ~,2fs, ~d addresses learnt"
                       (length (node:extra-peers)) dt
                       (+ (am:addrman-size am:*addrman*) (am:addrman-tried-count am:*addrman*)))))
      (check "only live, NODE_NETWORK fakes"
             (subsetp (ports-of (node:extra-peers)) live)
             (format nil "~a" (ports-of (node:extra-peers))))
      ;; a peer dies, and a new address is learnt: the next top-up replaces it
      (let ((victim (first (node:extra-peers))) (spare (live-peer)))
        (am:addrman-add am:*addrman* "127.0.0.1" spare)
        (p:disconnect victim)
        (check "a dead peer is replaced at the next top-up"
               (nl:wait-until (lambda () (and (= (length (node:extra-peers)) 3)
                                              (not (member victim (node:extra-peers)))))
                              :timeout 20)
               (format nil "~a" (ports-of (node:extra-peers))))
        (check "by the newly learnt peer" (member spare (ports-of (node:extra-peers)))))
      (node:stop-peer-manager)
      (let ((n (length (node:extra-peers))))
        (nl:pause-for 1.5)
        (check "stopped: no more top-ups" (and (null node:*peer-manager*)
                                               (= n (length (node:extra-peers)))))))
    (mapc #'p:disconnect (node:extra-peers))
    (p:disconnect bootstrap)
    (close-fakes)))

(defun run ()
  (setf *ok* t)
  (format t "~&== discovery-test (~a) ==~%" (lisp-implementation-type))
  ;; no test may reach a DNS seed
  (setf (fdefinition 'd:seed-from-dns) #'no-dns
        (fdefinition 'd::%resolve-a) #'no-dns)
  (nl:start-net)
  (unwind-protect
       (progn (test-connect-parallel)
              (test-connect-n-parallel)
              (test-peer-manager))
    (ignore-errors (node:stop-peer-manager))
    (close-fakes)
    (nl:stop-net))
  (format t "~&== discovery-test: ~:[FAIL~;PASS~] ==~%" *ok*)
  *ok*)
