;;;; src/ots.lisp — OpenTimestamps: read, write, create, upgrade and verify .ots proofs.
;;;;
;;;; An OpenTimestamps proof is a tree of operations that starts at a file's digest and
;;;; ends at attestations.  Each path is a commitment: append or prepend some bytes, hash,
;;;; repeat, until the message is a Bitcoin block's merkle root (a BitcoinBlockHeader
;;;; attestation names the height) or a calendar's promise to get it into one (a Pending
;;;; attestation names the calendar).  Verifying needs nothing but the block header at
;;;; that height, which a cl-consensus node already holds, so the check here is against
;;;; our own validated header chain and trusts no explorer.
;;;;
;;;; Format, as python-opentimestamps defines it (core/timestamp.py, op.py, notary.py):
;;;;   file      = MAGIC u8:1 crypt-op digest timestamp
;;;;   timestamp = (#xff item)* item              ; #xff: "another branch follows"
;;;;   item      = #x00 attestation | op timestamp
;;;;   op        = #x02 sha1 | #x03 ripemd160 | #x08 sha256 | #x67 keccak256
;;;;             | #xf0 append varbytes | #xf1 prepend varbytes | #xf2 reverse | #xf3 hexlify
;;;;   attestation = tag[8] varbytes(payload)
;;;; varuint is unsigned LEB128.  Serialization is canonical: attestations sorted, then ops
;;;; sorted, as the Python sorts them, so a file read and written back is byte-identical
;;;; (inspect/ots-test checks that on the reference client's example proofs).
;;;;
;;;; Representation: a TIMESTAMP holds its MSG, a list of ATTESTATIONs and a list of
;;;; (OP . TIMESTAMP) branches.  An OP is (KIND . ARG): (:sha256) or (:append . octets).
;;;; Timestamps are mutable and may be shared (a merkle tree's two leaves reach the same
;;;; node), which is how MERGE and STAMP build proofs, as the Python does.

(defpackage #:cl-consensus.ots
  (:use #:cl)
  (:local-nicknames (#:w #:cl-consensus.wire) (#:chain #:cl-consensus.chain)
                    (#:tx #:cl-consensus.tx))
  (:export
   ;; data
   #:timestamp #:timestamp-p #:make-timestamp #:timestamp-msg #:timestamp-attestations
   #:timestamp-ops
   #:attestation #:attestation-p #:attestation-kind #:attestation-tag #:attestation-uri
   #:attestation-height #:attestation-payload
   #:make-pending-attestation #:make-bitcoin-attestation
   #:detached #:detached-p #:make-detached #:detached-hash-op #:detached-digest
   #:detached-timestamp
   #:ots-error
   ;; operations on the tree
   #:apply-op #:add-op #:add-attestation #:merge-timestamp #:all-attestations
   #:timestamp-complete-p
   ;; bytes
   #:parse-ots #:serialize-ots #:parse-timestamp #:serialize-timestamp
   #:read-ots-file #:write-ots-file
   ;; creating, upgrading, verifying
   #:digest-file #:detached-for-file #:detached-for-digest
   #:*calendars* #:*calendar-whitelist* #:*calendar-timeout*
   #:stamp #:upgrade #:verify #:chain-header-fn #:info))

(in-package #:cl-consensus.ots)

(define-condition ots-error (error)
  ((message :initarg :message :reader ots-error-message))
  (:report (lambda (c s) (write-string (ots-error-message c) s))))

(defun fail (fmt &rest args)
  (error 'ots-error :message (apply #'format nil fmt args)))

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defun octets (n) (make-array n :element-type '(unsigned-byte 8)))

(defun to-octets (seq)
  (if (typep seq 'octets) seq (coerce seq 'octets)))

(defun cat (a b)
  (let ((out (octets (+ (length a) (length b)))))
    (replace out a) (replace out b :start1 (length a))
    out))

(defun octets< (a b)
  "Lexicographic order on byte vectors, a prefix first: Python's bytes <."
  (let ((m (mismatch a b)))
    (cond ((null m) nil)
          ((= m (length a)) t)
          ((= m (length b)) nil)
          (t (< (aref a m) (aref b m))))))

;;; ---------------------------------------------------------------------------------------
;;; Limits (the Python's; a proof outside them is malformed)
;;; ---------------------------------------------------------------------------------------

(defconstant +max-msg-length+ 4096)       ; Op.MAX_MSG_LENGTH
(defconstant +max-result-length+ 4096)    ; Op.MAX_RESULT_LENGTH, and an append/prepend arg
(defconstant +max-payload-size+ 8192)     ; TimeAttestation.MAX_PAYLOAD_SIZE
(defconstant +max-uri-length+ 1000)       ; PendingAttestation.MAX_URI_LENGTH
(defconstant +max-height+ (1- (expt 2 32)))
(defconstant +recursion-limit+ 256)

(defparameter +magic+
  (coerce #(#x00 #x4f #x70 #x65 #x6e #x54 #x69 #x6d #x65 #x73 #x74 #x61 #x6d #x70 #x73 ; \0OpenTimestamps
            #x00 #x00 #x50 #x72 #x6f #x6f #x66 #x00                                    ; \0\0Proof\0
            #xbf #x89 #xe2 #xe8 #x84 #xe8 #x92 #x94)
          'octets))

(defparameter +uri-chars+
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:")

;;; ---------------------------------------------------------------------------------------
;;; Operations
;;; ---------------------------------------------------------------------------------------

(defparameter +ops+
  ;; kind      tag   name         digest-length (crypt ops only)
  '((:sha1      #x02 "sha1"       20)
    (:ripemd160 #x03 "ripemd160"  20)
    (:sha256    #x08 "sha256"     32)
    (:keccak256 #x67 "keccak256"  32)
    (:append    #xf0 "append"     nil)
    (:prepend   #xf1 "prepend"    nil)
    (:reverse   #xf2 "reverse"    nil)
    (:hexlify   #xf3 "hexlify"    nil)))

(defun op-entry (kind) (or (assoc kind +ops+) (fail "unknown op ~s" kind)))
(defun op-tag (op) (second (op-entry (car op))))
(defun op-name (op) (third (op-entry (car op))))
(defun crypt-op-p (kind) (fourth (assoc kind +ops+)))
(defun digest-length (kind) (or (fourth (assoc kind +ops+)) (fail "~s is not a hash op" kind)))
(defun binary-op-p (op) (member (car op) '(:append :prepend)))

(defun op-equal (a b) (and (eq (car a) (car b)) (equalp (cdr a) (cdr b))))

(defun op< (a b)
  (let ((ta (op-tag a)) (tb (op-tag b)))
    (if (= ta tb) (and (binary-op-p a) (octets< (cdr a) (cdr b))) (< ta tb))))

(defun hexlify (msg)
  (let ((out (octets (* 2 (length msg)))) (digits "0123456789abcdef"))
    (dotimes (i (length msg) out)
      (setf (aref out (* 2 i)) (char-code (char digits (ash (aref msg i) -4)))
            (aref out (1+ (* 2 i))) (char-code (char digits (logand (aref msg i) 15)))))))

(defun hash-octets (kind msg)
  (ecase kind
    (:sha256 (natrium:sha256 msg))
    (:sha1 (natrium:sha1 msg))
    (:ripemd160 (natrium:ripemd160 msg))
    (:keccak256 (natrium:keccak256 msg))))

(defun apply-op (op msg)
  "The result of OP on the byte vector MSG.  Signals OTS-ERROR where the Python raises
   MsgValueError: a message or result over 4096 bytes, reverse or hexlify of nothing."
  (let ((msg (to-octets msg)))
    (when (> (length msg) (if (eq (car op) :hexlify) (floor +max-result-length+ 2) +max-msg-length+))
      (fail "message too long for ~a: ~d bytes" (op-name op) (length msg)))
    (let ((r (ecase (car op)
               ((:sha1 :ripemd160 :sha256 :keccak256) (hash-octets (car op) msg))
               (:append (cat msg (cdr op)))
               (:prepend (cat (cdr op) msg))
               (:reverse (when (zerop (length msg)) (fail "can't reverse an empty message"))
                (reverse msg))
               (:hexlify (when (zerop (length msg)) (fail "can't hexlify an empty message"))
                (hexlify msg)))))
      (when (> (length r) +max-result-length+)
        (fail "result of ~a too long: ~d bytes" (op-name op) (length r)))
      r)))

;;; ---------------------------------------------------------------------------------------
;;; Attestations
;;; ---------------------------------------------------------------------------------------

(defparameter +attestation-tags+
  `((:pending  . ,(w:hex->bytes "83dfe30d2ef90c8e"))
    (:bitcoin  . ,(w:hex->bytes "0588960d73d71901"))
    (:litecoin . ,(w:hex->bytes "06869a0d73d71b45"))
    (:ethereum . ,(w:hex->bytes "30fe8087b5c7ead7"))))

(defstruct (attestation (:constructor %make-attestation (kind tag payload)))
  kind      ; :pending :bitcoin :litecoin :ethereum :unknown
  tag       ; 8 octets
  payload)  ; the URI string (:pending), the height (chains), the raw payload (:unknown)

(defun kind-tag (kind) (cdr (assoc kind +attestation-tags+)))

(defun check-uri (uri)
  (when (> (length uri) +max-uri-length+) (fail "calendar URI too long"))
  (let ((bad (find-if-not (lambda (c) (find c +uri-chars+)) uri)))
    (when bad (fail "calendar URI ~s has an invalid character ~s" uri bad)))
  uri)

(defun make-pending-attestation (uri)
  (%make-attestation :pending (kind-tag :pending) (check-uri uri)))

(defun make-bitcoin-attestation (height)
  (unless (<= 0 height +max-height+) (fail "block height ~d out of range" height))
  (%make-attestation :bitcoin (kind-tag :bitcoin) height))

(defun attestation-uri (a) (and (eq (attestation-kind a) :pending) (attestation-payload a)))
(defun attestation-height (a)
  (and (member (attestation-kind a) '(:bitcoin :litecoin :ethereum)) (attestation-payload a)))

(defun attestation-equal (a b)
  (and (equalp (attestation-tag a) (attestation-tag b))
       (equal (attestation-kind a) (attestation-kind b))
       (equalp (attestation-payload a) (attestation-payload b))))

(defun attestation< (a b)
  "The Python's order: by tag, then by URI, height or (tag, payload) within a kind."
  (let ((ta (attestation-tag a)) (tb (attestation-tag b)))
    (cond ((not (equalp ta tb)) (octets< ta tb))
          ((not (eq (attestation-kind a) (attestation-kind b))) nil)
          (t (ecase (attestation-kind a)
               (:pending (and (string< (attestation-payload a) (attestation-payload b)) t))
               ((:bitcoin :litecoin :ethereum) (< (attestation-payload a) (attestation-payload b)))
               (:unknown (octets< (attestation-payload a) (attestation-payload b))))))))

;;; ---------------------------------------------------------------------------------------
;;; Timestamps
;;; ---------------------------------------------------------------------------------------

(defstruct (timestamp (:constructor %make-timestamp (msg)))
  msg
  (attestations '())
  (ops '()))          ; list of (op . timestamp)

(defun make-timestamp (msg)
  (let ((msg (to-octets msg)))
    (when (> (length msg) +max-msg-length+) (fail "message exceeds ~d bytes" +max-msg-length+))
    (%make-timestamp msg)))

(defun add-attestation (stamp attestation)
  "Add ATTESTATION to STAMP unless an equal one is there (they are a set).  Returns it."
  (unless (find attestation (timestamp-attestations stamp) :test #'attestation-equal)
    (push attestation (timestamp-attestations stamp)))
  attestation)

(defun add-op (stamp op)
  "The timestamp OP leads to from STAMP, made (with OP applied to STAMP's message) if
   STAMP has no such branch yet: the Python's stamp.ops.add(op)."
  (let ((branch (assoc op (timestamp-ops stamp) :test #'op-equal)))
    (if branch
        (cdr branch)
        (let ((child (make-timestamp (apply-op op (timestamp-msg stamp)))))
          (setf (timestamp-ops stamp) (append (timestamp-ops stamp) (list (cons op child))))
          child))))

(defun merge-timestamp (stamp other)
  "Fold every attestation and branch of OTHER into STAMP; the two must commit to the
   same message.  Returns STAMP."
  (unless (equalp (timestamp-msg stamp) (timestamp-msg other))
    (fail "can't merge timestamps for different messages"))
  (dolist (a (timestamp-attestations other)) (add-attestation stamp a))
  (loop for (op . child) in (timestamp-ops other)
        do (merge-timestamp (add-op stamp op) child))
  stamp)

(defun all-attestations (stamp)
  "Every (MSG . ATTESTATION) in STAMP's tree, depth first."
  (append (mapcar (lambda (a) (cons (timestamp-msg stamp) a)) (timestamp-attestations stamp))
          (loop for (nil . child) in (timestamp-ops stamp) append (all-attestations child))))

(defun timestamp-complete-p (stamp)
  "True when STAMP holds a Bitcoin attestation somewhere: it no longer depends on a
   calendar keeping a promise."
  (some (lambda (ma) (eq (attestation-kind (cdr ma)) :bitcoin)) (all-attestations stamp)))

(defstruct (detached (:constructor %make-detached (hash-op timestamp)))
  hash-op      ; :sha256 :sha1 :ripemd160 :keccak256
  timestamp)

(defun detached-digest (d) (timestamp-msg (detached-timestamp d)))

(defun make-detached (hash-op timestamp)
  (unless (crypt-op-p hash-op) (fail "~s is not a file hash op" hash-op))
  (unless (= (length (timestamp-msg timestamp)) (digest-length hash-op))
    (fail "a ~(~a~) digest is ~d bytes, not ~d" hash-op (digest-length hash-op)
          (length (timestamp-msg timestamp))))
  (%make-detached hash-op timestamp))

;;; ---------------------------------------------------------------------------------------
;;; Reading
;;; ---------------------------------------------------------------------------------------

(defstruct (rd (:constructor make-rd (buf &optional (pos 0) (end (length buf)))))
  buf pos end)

(defun rd-u8 (r)
  (when (>= (rd-pos r) (rd-end r)) (fail "truncated proof"))
  (prog1 (aref (rd-buf r) (rd-pos r)) (incf (rd-pos r))))

(defun rd-bytes (r n)
  (when (> (+ (rd-pos r) n) (rd-end r)) (fail "truncated proof"))
  (prog1 (subseq (rd-buf r) (rd-pos r) (+ (rd-pos r) n)) (incf (rd-pos r) n)))

(defun rd-varuint (r)
  (loop with value = 0
        for shift from 0 by 7
        for b = (rd-u8 r)
        do (when (> shift 63) (fail "varuint too long"))
           (setf value (logior value (ash (logand b #x7f) shift)))
        while (logbitp 7 b)
        finally (return value)))

(defun rd-varbytes (r max &optional (min 0))
  (let ((n (rd-varuint r)))
    (when (> n max) (fail "varbytes too long: ~d > ~d" n max))
    (when (< n min) (fail "varbytes too short: ~d < ~d" n min))
    (rd-bytes r n)))

(defun rd-eof (r)
  (unless (= (rd-pos r) (rd-end r)) (fail "~d trailing bytes" (- (rd-end r) (rd-pos r)))))

(defun read-attestation (r)
  (let* ((tag (rd-bytes r 8))
         (payload (rd-varbytes r +max-payload-size+))
         (kind (car (rassoc tag +attestation-tags+ :test #'equalp))))
    (if (null kind)
        (%make-attestation :unknown tag payload)
        (let* ((p (make-rd payload))
               (a (ecase kind
                    (:pending
                     (let ((uri (rd-varbytes p +max-uri-length+)))
                       (make-pending-attestation (map 'string #'code-char uri))))
                    ((:bitcoin :litecoin :ethereum)
                     (let ((h (rd-varuint p)))
                       (when (> h +max-height+) (fail "block height too large: ~d" h))
                       (%make-attestation kind tag h))))))
          (rd-eof p)
          a))))

(defun read-op (r tag)
  (let ((kind (car (find tag +ops+ :key #'second))))
    (unless kind (fail "unknown operation tag #x~2,'0x" tag))
    (if (member kind '(:append :prepend))
        (cons kind (rd-varbytes r +max-result-length+ 1))
        (list kind))))

(defun read-timestamp (r msg &optional (depth +recursion-limit+))
  (when (zerop depth) (fail "proof nested deeper than ~d" +recursion-limit+))
  (let ((stamp (make-timestamp msg)))
    (flet ((item (tag)
             (if (zerop tag)
                 (add-attestation stamp (read-attestation r))
                 (let ((op (read-op r tag)))
                   (when (assoc op (timestamp-ops stamp) :test #'op-equal)
                     (fail "op ~a repeated" (op-name op)))
                   (let ((child (read-timestamp r (apply-op op msg) (1- depth))))
                     (setf (timestamp-ops stamp)
                           (append (timestamp-ops stamp) (list (cons op child)))))))))
      (loop for tag = (rd-u8 r)
            while (= tag #xff)
            do (item (rd-u8 r))
            finally (item tag)))
    stamp))

(defun parse-timestamp (octets msg)
  "The timestamp OCTETS spell for MSG (what a calendar answers: no header, no digest)."
  (let* ((r (make-rd (to-octets octets)))
         (stamp (read-timestamp r msg)))
    (rd-eof r)
    stamp))

(defun parse-ots (octets)
  "The DETACHED proof in the bytes of an .ots file.  Signals OTS-ERROR if it is not one."
  (let ((r (make-rd (to-octets octets))))
    (unless (and (>= (length octets) (length +magic+))
                 (equalp (rd-bytes r (length +magic+)) +magic+))
      (fail "not an OpenTimestamps proof (bad magic)"))
    (let ((major (rd-u8 r)))
      (unless (= major 1) (fail "proof version ~d not supported" major)))
    (let* ((kind (car (find (rd-u8 r) +ops+ :key #'second))))
      (unless (crypt-op-p kind) (fail "file hash op is not a hash"))
      (let* ((digest (rd-bytes r (digest-length kind)))
             (stamp (read-timestamp r digest)))
        (rd-eof r)
        (make-detached kind stamp)))))

;;; ---------------------------------------------------------------------------------------
;;; Writing
;;; ---------------------------------------------------------------------------------------

(defstruct (wr (:constructor make-wr ()))
  (buf (make-array 256 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))

(defun wr-u8 (w b) (vector-push-extend b (wr-buf w)))
(defun wr-bytes (w bytes) (loop for b across bytes do (wr-u8 w b)))
(defun wr-varuint (w n)
  (loop do (let ((b (logand n #x7f)))
             (setf n (ash n -7))
             (wr-u8 w (if (zerop n) b (logior b #x80))))
        until (zerop n)))
(defun wr-varbytes (w bytes) (wr-varuint w (length bytes)) (wr-bytes w bytes))
(defun wr-octets (w) (coerce (wr-buf w) 'octets))

(defun write-attestation (w a)
  (wr-bytes w (attestation-tag a))
  (wr-varbytes w (ecase (attestation-kind a)
                   (:unknown (attestation-payload a))
                   (:pending (let ((p (make-wr)))
                               (wr-varbytes p (map 'octets #'char-code (attestation-payload a)))
                               (wr-octets p)))
                   ((:bitcoin :litecoin :ethereum)
                    (let ((p (make-wr))) (wr-varuint p (attestation-payload a)) (wr-octets p))))))

(defun write-op (w op)
  (wr-u8 w (op-tag op))
  (when (binary-op-p op) (wr-varbytes w (cdr op))))

(defun sorted-attestations (stamp)
  (sort (copy-list (timestamp-attestations stamp)) #'attestation<))

(defun sorted-ops (stamp)
  (sort (copy-list (timestamp-ops stamp)) #'op< :key #'car))

(defun write-timestamp (w stamp)
  (let ((atts (sorted-attestations stamp))
        (ops (sorted-ops stamp)))
    (when (and (null atts) (null ops)) (fail "an empty timestamp can't be written"))
    (loop for (a . more) on atts
          do (when (or more ops) (wr-u8 w #xff))
             (wr-u8 w #x00)
             (write-attestation w a))
    (loop for ((op . child) . more) on ops
          do (when more (wr-u8 w #xff))
             (write-op w op)
             (write-timestamp w child))))

(defun serialize-timestamp (stamp)
  (let ((w (make-wr))) (write-timestamp w stamp) (wr-octets w)))

(defun serialize-ots (d)
  "The bytes of the .ots file for the DETACHED proof D."
  (let ((w (make-wr)))
    (wr-bytes w +magic+)
    (wr-u8 w 1)
    (write-op w (list (detached-hash-op d)))
    (wr-bytes w (detached-digest d))
    (write-timestamp w (detached-timestamp d))
    (wr-octets w)))

(defun read-file-octets (path)
  (with-open-file (s path :element-type '(unsigned-byte 8))
    (let ((buf (octets (file-length s))))
      (read-sequence buf s)
      buf)))

(defun read-ots-file (path) (parse-ots (read-file-octets path)))

(defun write-ots-file (d path)
  "Write D to PATH by way of PATH.partial, renamed over PATH when complete."
  (let ((tmp (concatenate 'string (namestring path) ".partial")))
    (with-open-file (s tmp :direction :output :element-type '(unsigned-byte 8)
                           :if-exists :supersede)
      (write-sequence (serialize-ots d) s))
    (rename-file tmp path)
    path))

;;; ---------------------------------------------------------------------------------------
;;; Digests of files
;;; ---------------------------------------------------------------------------------------

(defun digest-file (path &optional (hash-op :sha256))
  "HASH-OP's digest of the file at PATH.  SHA-256 and SHA-1 stream; the others read the file."
  (case hash-op
    ((:sha256 :sha1)
     (with-open-file (s path :element-type '(unsigned-byte 8))
       (let ((buf (octets 65536))
             (st (if (eq hash-op :sha256) (natrium:make-sha256-state) (natrium:sha1-init))))
         (loop for n = (read-sequence buf s)
               while (plusp n)
               do (if (eq hash-op :sha256)
                      (natrium:sha256-update st buf :end n)
                      (natrium:sha1-update st buf 0 n)))
         (if (eq hash-op :sha256)
             (natrium:sha256-final-into st (octets 32))
             (natrium:sha1-final st)))))
    (t (hash-octets hash-op (read-file-octets path)))))

(defun detached-for-digest (digest &optional (hash-op :sha256))
  (make-detached hash-op (make-timestamp digest)))

(defun detached-for-file (path &optional (hash-op :sha256))
  "A proof with nothing in it yet for the file at PATH: STAMP fills it."
  (detached-for-digest (digest-file path hash-op) hash-op))

;;; ---------------------------------------------------------------------------------------
;;; Calendars: stamping and upgrading
;;; ---------------------------------------------------------------------------------------

(defparameter *calendars*
  '("https://a.pool.opentimestamps.org" "https://b.pool.opentimestamps.org"
    "https://a.pool.eternitywall.com" "https://ots.btc.catallaxy.com")
  "Where STAMP submits: the OpenTimestamps client's default aggregators.")

(defparameter *calendar-whitelist*
  '("https://*.calendar.opentimestamps.org" "https://*.calendar.eternitywall.com"
    "https://*.calendar.catallaxy.com")
  "The calendars UPGRADE will ask about a pending attestation: a proof names its own
   calendars, and a proof from a stranger should not choose who we connect to.  A `*'
   in the host matches any run of characters, as fnmatch's does.  The OpenTimestamps
   client's default whitelist.")

(defparameter *calendar-timeout* 10 "Seconds to wait for a calendar.")

(defconstant +max-calendar-response+ 10000)

(defun split-url (url)
  "(values scheme authority path) of URL, or NIL if it is not scheme://authority[/path]."
  (let ((sep (search "://" url)))
    (when sep
      (let* ((rest (subseq url (+ sep 3)))
             (slash (position #\/ rest)))
        (values (subseq url 0 sep) (subseq rest 0 slash) (if slash (subseq rest slash) ""))))))

(defun glob-match (pattern string)
  "fnmatch's `*' (any run of characters, dots included); no other wildcard."
  (let ((star (position #\* pattern)))
    (if (null star)
        (string= pattern string)
        (let ((pre (subseq pattern 0 star)) (post (subseq pattern (1+ star))))
          (and (>= (length string) (length pre))
               (string= pre string :end2 (length pre))
               (loop for i from (length pre) to (length string)
                     thereis (glob-match post (subseq string i))))))))

(defun whitelisted-p (uri &optional (whitelist *calendar-whitelist*))
  "True if URI is on WHITELIST: the same scheme, port and path, and a host the pattern's
   host globs (the reference client's UrlWhitelist)."
  (multiple-value-bind (scheme authority path) (split-url uri)
    (and scheme (plusp (length authority)) (not (find #\@ authority))
         (some (lambda (pattern)
                 (multiple-value-bind (pscheme pauth ppath) (split-url pattern)
                   (and (string= scheme pscheme) (string= path ppath)
                        (glob-match pauth authority))))
               whitelist))))

(defun calendar-url (base path)
  (concatenate 'string (string-right-trim "/" base) "/" path))

(defun calendar-request (method url body)
  "One request to a calendar, no redirects.  (values status octets)."
  (let* ((seal.http:*user-agent* "cl-consensus-ots")
         (r (seal.http:request method url
                               :headers '(("Accept" . "application/vnd.opentimestamps.v1"))
                               :body body :max-redirects 0 :timeout *calendar-timeout*
                               :max-body (1+ +max-calendar-response+)))
         (body (to-octets (or (seal.http:response-body r) (octets 0)))))
    (when (> (length body) +max-calendar-response+) (fail "calendar ~a answered too much" url))
    (values (seal.http:response-status r) body)))

(defun submit (calendar digest)
  "Ask CALENDAR to timestamp DIGEST; the timestamp it promises, for DIGEST."
  (multiple-value-bind (status body) (calendar-request "POST" (calendar-url calendar "digest") digest)
    (unless (= status 200) (fail "calendar ~a answered ~d" calendar status))
    (parse-timestamp body digest)))

(defun fetch (calendar commitment)
  "What CALENDAR now has for COMMITMENT, or NIL if it has nothing more yet (404)."
  (multiple-value-bind (status body)
      (calendar-request "GET" (calendar-url calendar (concatenate 'string "timestamp/"
                                                                  (w:bytes->hex commitment)))
                        nil)
    (case status
      (200 (parse-timestamp body commitment))
      (404 nil)
      (t (fail "calendar ~a answered ~d" calendar status)))))

(defun cat-sha256 (left right)
  "Join two timestamps: LEFT ++ RIGHT, hashed.  Both reach the same new node."
  (let ((joined (add-op left (cons :append (timestamp-msg right)))))
    (push (cons (cons :prepend (timestamp-msg left)) joined) (timestamp-ops right))
    (add-op joined (list :sha256))))

(defun merkle-tip (stamps)
  (loop while (cdr stamps)
        do (setf stamps (loop for (a b) on stamps by #'cddr
                              collect (if b (cat-sha256 a b) a))))
  (car stamps))

(defun stamp (proofs &key (calendars *calendars*) (min-calendars (min 2 (length calendars)))
                          (log *error-output*))
  "Timestamp PROOFS (a DETACHED, or a list of them) with CALENDARS, as `ots stamp' does:
   each digest gets a 16-byte random nonce appended and is hashed (so a calendar learns
   nothing about the file), the results are joined in a merkle tree, and its tip goes to
   every calendar.  Each calendar's answer is merged into the tree, so every proof ends in
   a pending attestation per calendar that answered.  Signals OTS-ERROR if fewer than
   MIN-CALENDARS answered.  Returns PROOFS, filled in."
  (let* ((list (if (listp proofs) proofs (list proofs)))
         (leaves (mapcar (lambda (d)
                           (add-op (add-op (detached-timestamp d)
                                           (cons :append (natrium:random-bytes 16)))
                                   (list :sha256)))
                         list))
         (tip (merkle-tip leaves))
         (ok 0))
    (dolist (cal calendars)
      (handler-case (progn (merge-timestamp tip (submit cal (timestamp-msg tip)))
                           (incf ok))
        (error (e) (when log (format log "~&ots: calendar ~a: ~a~%" cal e)))))
    (when (< ok min-calendars)
      (fail "only ~d of ~d calendars answered; ~d needed" ok (length calendars) min-calendars))
    proofs))

(defun stamps-with-pending (stamp)
  "The sub-timestamps of STAMP that carry attestations, as the client's upgrade walks."
  (if (timestamp-attestations stamp)
      (list stamp)
      (loop for (nil . child) in (timestamp-ops stamp) append (stamps-with-pending child))))

(defun upgrade (proof &key (whitelist *calendar-whitelist*) calendars (log *error-output*))
  "Ask the calendars of PROOF's pending attestations whether they have a Bitcoin
   attestation yet, and merge what they have.  A calendar not on WHITELIST is not
   asked, unless CALENDARS names the ones to ask instead.  Returns true if PROOF gained
   an attestation."
  (let* ((stamp (detached-timestamp proof))
         (before (length (all-attestations stamp))))
    (dolist (sub (stamps-with-pending stamp))
      (dolist (a (timestamp-attestations sub))
        (when (eq (attestation-kind a) :pending)
          (let ((uri (attestation-uri a)))
            (dolist (cal (or calendars
                             (if (whitelisted-p uri whitelist)
                                 (list uri)
                                 (progn (when log (format log "~&ots: ignoring calendar ~a: not whitelisted~%" uri))
                                        nil))))
              (handler-case (let ((more (fetch cal (timestamp-msg sub))))
                              (when more (merge-timestamp sub more)))
                (error (e) (when log (format log "~&ots: calendar ~a: ~a~%" cal e)))))))))
    (> (length (all-attestations stamp)) before)))

;;; ---------------------------------------------------------------------------------------
;;; Verifying
;;; ---------------------------------------------------------------------------------------

(defun chain-header-fn (height)
  "The active chain's header at HEIGHT from cl-consensus's header store, or NIL."
  (and (boundp 'chain::*by-height*) chain::*by-height*
       (chain:header-at-height height)))

(defun header-merkle-and-time (h)
  "(values merkle-root time) of a header given as a chain HEADER or its 80 bytes."
  (if (typep h 'chain:header)
      (values (chain:header-merkle h) (chain:header-time h))
      (let ((hd (chain:parse-header (w:make-reader (to-octets h)))))
        (values (chain:header-merkle hd) (chain:header-time hd)))))

(defun verify (proof &key (header-fn #'chain-header-fn))
  "Check PROOF's Bitcoin attestations against block headers: HEADER-FN maps a height to
   the header there (a chain HEADER or 80 bytes) or NIL; by default the node's own
   header chain.  An attestation is good when the message it attests is the header's
   merkle root.  Returns two values: a list of (HEIGHT TIME) for the good ones, earliest
   first, and the heights HEADER-FN had no header for.  Signals OTS-ERROR when a header
   is there and its merkle root differs: that proof is false, or names the wrong chain."
  (let ((good '()) (missing '()))
    (loop for (msg . a) in (all-attestations (detached-timestamp proof))
          when (eq (attestation-kind a) :bitcoin)
            do (let* ((height (attestation-height a))
                      (h (funcall header-fn height)))
                 (if (null h)
                     (pushnew height missing)
                     (multiple-value-bind (merkle time) (header-merkle-and-time h)
                       (unless (= (length msg) 32)
                         (fail "Bitcoin attestation at ~d is on a ~d-byte message" height (length msg)))
                       (unless (equalp msg merkle)
                         (fail "Bitcoin attestation at ~d: the message ~a is not the block's merkle root ~a"
                               height (w:bytes->hex msg) (w:bytes->hex merkle)))
                       (pushnew (list height time) good :test #'equal)))))
    (values (sort good #'< :key #'first) (sort missing #'<))))

;;; ---------------------------------------------------------------------------------------
;;; INFO: `ots info', line for line
;;; ---------------------------------------------------------------------------------------

(defun python-bytes-repr (bytes)
  (let* ((sq (find 39 bytes)) (dq (find 34 bytes))
         (quote (if (and sq (not dq)) #\" #\')))
    (with-output-to-string (s)
      (write-char #\b s) (write-char quote s)
      (loop for b across bytes
            do (cond ((= b 92) (write-string "\\\\" s))
                     ((= b (char-code quote)) (write-char #\\ s) (write-char quote s))
                     ((= b 9) (write-string "\\t" s))
                     ((= b 10) (write-string "\\n" s))
                     ((= b 13) (write-string "\\r" s))
                     ((<= 32 b 126) (write-char (code-char b) s))
                     (t (format s "\\x~(~2,'0x~)" b))))
      (write-char quote s))))

(defun attestation-string (a)
  (ecase (attestation-kind a)
    (:pending (format nil "PendingAttestation('~a')" (attestation-payload a)))
    (:bitcoin (format nil "BitcoinBlockHeaderAttestation(~d)" (attestation-payload a)))
    (:litecoin (format nil "LitecoinBlockHeaderAttestation(~d)" (attestation-payload a)))
    (:ethereum (format nil "EthereumBlockHeaderAttestation(~d)" (attestation-payload a)))
    (:unknown (format nil "UnknownAttestation(~a, ~a)" (python-bytes-repr (attestation-tag a))
                      (python-bytes-repr (attestation-payload a))))))

(defun op-string (op)
  (if (binary-op-p op)
      (format nil "~a ~a" (op-name op) (w:bytes->hex (cdr op)))
      (op-name op)))

(defun txid-of (msg)
  "If MSG is exactly one serialized Bitcoin transaction, its txid in display order."
  (ignore-errors
   (let* ((r (w:make-reader msg))
          (tx (tx:parse-tx r)))
     (and (w:reader-eof-p r) (plusp (length (tx:tx-inputs tx)))
          (w:bytes->hex (reverse (w:hash256 msg)))))))

(defun write-tree (stamp s indent)
  (let ((pad (make-string indent :initial-element #\Space))
        (msg (timestamp-msg stamp)))
    (dolist (a (sorted-attestations stamp))
      (format s "~averify ~a~%" pad (attestation-string a))
      (case (attestation-kind a)
        (:bitcoin (format s "~a# Bitcoin block merkle root ~a~%" pad (w:bytes->hex (reverse msg))))
        (:litecoin (format s "~a# Litecoin block merkle root ~a~%" pad (w:bytes->hex (reverse msg))))))
    (let ((ops (sorted-ops stamp)))
      (cond ((cdr ops)
             (let ((txid (txid-of msg)))
               (loop for (op . child) in ops
                     do (when txid (format s "~a* Transaction id ~a~%" pad txid))
                        (format s "~a -> ~a~%" pad (op-string op))
                        (write-tree child s (+ indent 4)))))
            (ops
             (let ((txid (txid-of msg)))
               (when txid (format s "~a# Transaction id ~a~%" pad txid)))
             (format s "~a~a~%" pad (op-string (car (first ops))))
             (write-tree (cdr (first ops)) s indent))))))

(defun info (proof &optional (stream *standard-output*))
  "Print PROOF as `ots info' prints it."
  (format stream "File ~(~a~) hash: ~a~%Timestamp:~%" (detached-hash-op proof)
          (w:bytes->hex (detached-digest proof)))
  (write-tree (detached-timestamp proof) stream 0)
  (terpri stream)
  (values))
