;;;; inspect/ots-test.lisp
;;;;
;;;; Gate — OpenTimestamps proofs (src/ots.lisp), against the reference client.
;;;;
;;;; The vectors are the reference client's example proofs (inspect/ots-vectors/README.md):
;;;; every one must be written back byte for byte, and INFO must print what
;;;; python-opentimestamps prints for it, line for line.  The Bitcoin attestations are
;;;; checked against the real mainnet headers they name, which are themselves checked
;;;; against their block hashes; a proof whose attestation does NOT match its block
;;;; (bad-stamp) must be refused, as must the reference's invalid proofs and every
;;;; truncation of a good one.  Offline: STAMP's tree is built with no calendar and a
;;;; calendar's answer merged in by hand.
;;;;
;;;;   bin/test runs this gate with the others.  Alone, in an image:
;;;;     (asdf:load-system "cl-consensus/test") (ots-test:run)

(defpackage #:ots-test
  (:use #:cl)
  (:local-nicknames (#:ots #:cl-consensus.ots) (#:w #:cl-consensus.wire))
  (:export #:run))

(in-package #:ots-test)

(defvar *checks* 0)
(defvar *fails* 0)

(defun ok (label result)
  (incf *checks*)
  (if result
      (format t "~&  ok    ~a~%" label)
      (progn (incf *fails*) (format t "~&  FAIL  ~a~%" label)))
  result)

(defun vec (name) (asdf:system-relative-pathname "cl-consensus" (concatenate 'string "inspect/ots-vectors/" name)))

(defun file-octets (path)
  (with-open-file (s path :element-type '(unsigned-byte 8))
    (let ((b (make-array (file-length s) :element-type '(unsigned-byte 8)))) (read-sequence b s) b)))

(defun file-string (path)
  (with-open-file (s path :external-format :utf-8)
    (let* ((str (make-string (file-length s))) (n (read-sequence str s))) (subseq str 0 n))))

(defparameter *proofs*
  '("bad-stamp.txt" "bitcoin.pdf" "different-blockchains.txt" "empty" "gdp2q25-2nd.pdf"
    "hello-world.txt" "incomplete.txt" "known-and-unknown-notary.txt" "merkle1.txt"
    "merkle2.txt" "merkle3.txt" "two-calendars.txt" "unknown-notary.txt"
    "incomplete.txt.upgraded"))

(defun ots-error-p (thunk)
  "True if THUNK signals OTS-ERROR -- not some other error, which would mean the parser
   ran off the end of something instead of refusing the input."
  (handler-case (progn (funcall thunk) nil)
    (ots:ots-error () t)
    (error (e) (format t "~&        (not an ots-error: ~a: ~a)~%" (type-of e) e) nil)))

(defun headers ()
  "height -> 80 header bytes, from headers.txt, each checked against its block hash."
  (let ((table (make-hash-table)))
    (with-open-file (s (vec "headers.txt"))
      (loop for line = (read-line s nil)
            while line
            unless (or (zerop (length line)) (char= (char line 0) #\#))
              do (destructuring-bind (height hash hex) (uiop:split-string line :separator " ")
                   (let ((h (w:hex->bytes hex)))
                     (ok (format nil "header ~a hashes to its block hash" height)
                         (string= (w:bytes->hex (reverse (w:hash256 h))) hash))
                     (setf (gethash (parse-integer height) table) h)))))
    table))

(defun header-time (h) (logior (aref h 68) (ash (aref h 69) 8) (ash (aref h 70) 16) (ash (aref h 71) 24)))

(defun run ()
  (setf *checks* 0 *fails* 0)
  (format t "~&ots-test: OpenTimestamps proofs~%")

  ;; 1. every example proof: read, written back byte for byte, INFO as the Python prints it
  (dolist (name *proofs*)
    (let* ((bytes (file-octets (vec (concatenate 'string name ".ots"))))
           (proof (ots:parse-ots bytes)))
      (ok (format nil "~a: written back byte for byte" name)
          (equalp (ots:serialize-ots proof) bytes))
      (let ((mine (with-output-to-string (s) (ots:info proof s)))
            (theirs (file-string (vec (concatenate 'string name ".info")))))
        (unless (ok (format nil "~a: INFO as python-opentimestamps prints it" name)
                    (string= mine theirs))
          (format t "~&--- ours~%~a~&--- python~%~a~%" mine theirs)))))

  ;; 2. the digests of the stamped files are the digests in their proofs
  (dolist (name '("hello-world.txt" "bad-stamp.txt" "incomplete.txt" "empty"))
    (let ((proof (ots:read-ots-file (vec (concatenate 'string name ".ots")))))
      (ok (format nil "~a: file digest matches the proof" name)
          (equalp (ots:digest-file (vec name)) (ots:detached-digest proof)))))

  ;; 3. Bitcoin attestations against the real headers
  (let* ((table (headers))
         (fn (lambda (height) (gethash height table))))
    (dolist (case '(("hello-world.txt" 358391) ("empty" 129405) ("bitcoin.pdf" 465751)
                    ("gdp2q25-2nd.pdf" 912095)
                    ;; incomplete.txt.ots after our own UPGRADE asked its calendar (2026-12-04)
                    ("incomplete.txt.upgraded" 428648)))
      (destructuring-bind (name height) case
        (multiple-value-bind (good missing)
            (ots:verify (ots:read-ots-file (vec (concatenate 'string name ".ots"))) :header-fn fn)
          (ok (format nil "~a: verifies at block ~d, time from its header" name height)
              (and (equal good (list (list height (header-time (gethash height table)))))
                   (null missing))))))
    (ok "bad-stamp.txt: an attestation that is not the block's merkle root is refused"
        (ots-error-p (lambda () (ots:verify (ots:read-ots-file (vec "bad-stamp.txt.ots")) :header-fn fn))))
    (multiple-value-bind (good missing)
        (ots:verify (ots:read-ots-file (vec "hello-world.txt.ots")) :header-fn (constantly nil))
      (ok "no header at hand: reported missing, not verified" (and (null good) (equal missing '(358391)))))
    (multiple-value-bind (good missing)
        (ots:verify (ots:read-ots-file (vec "incomplete.txt.ots")) :header-fn fn)
      (ok "a pending-only proof verifies nothing" (and (null good) (null missing))))
    (ok "complete-p: hello-world yes, incomplete no"
        (and (ots:timestamp-complete-p (ots:detached-timestamp (ots:read-ots-file (vec "hello-world.txt.ots"))))
             (not (ots:timestamp-complete-p (ots:detached-timestamp (ots:read-ots-file (vec "incomplete.txt.ots"))))))))

  ;; 4. refusals: the reference's invalid proofs, every truncation, a trailing byte
  (dolist (name '("bad-major-version" "exceeds-max-msg-length" "invalid-file-digest-type"))
    (ok (format nil "invalid/~a refused" name)
        (ots-error-p (lambda () (ots:read-ots-file (vec (format nil "invalid/~a.ots" name)))))))
  (let ((bytes (file-octets (vec "hello-world.txt.ots"))))
    (ok "every truncation of hello-world.txt.ots refused with OTS-ERROR"
        (loop for n below (length bytes)
              always (ots-error-p (lambda () (ots:parse-ots (subseq bytes 0 n))))))
    (ok "a trailing byte refused"
        (ots-error-p (lambda () (ots:parse-ots (concatenate '(vector (unsigned-byte 8)) bytes #(0)))))))

  ;; 5. operations (the Python's results)
  (let ((m (w:ascii->bytes "abc")))
    (ok "append / prepend / reverse / hexlify"
        (and (equalp (ots:apply-op (cons :append (w:ascii->bytes "de")) m) (w:ascii->bytes "abcde"))
             (equalp (ots:apply-op (cons :prepend (w:ascii->bytes "de")) m) (w:ascii->bytes "deabc"))
             (equalp (ots:apply-op (list :reverse) m) (w:ascii->bytes "cba"))
             (equalp (ots:apply-op (list :hexlify) m) (w:ascii->bytes "616263"))))
    (ok "keccak256 op"
        (string= (w:bytes->hex (ots:apply-op (list :keccak256) m))
                 "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"))
    (ok "reverse of nothing refused" (ots-error-p (lambda () (ots:apply-op (list :reverse) #()))))
    (ok "a result over 4096 bytes refused"
        (ots-error-p (lambda () (ots:apply-op (cons :append (make-array 4000 :element-type '(unsigned-byte 8)))
                                              (make-array 100 :element-type '(unsigned-byte 8)))))))

  ;; 6. STAMP's tree, offline: three digests, no calendar, then one calendar's answer
  (let* ((proofs (loop for i below 3
                       collect (ots:detached-for-digest (natrium:sha256 (w:ascii->bytes (format nil "doc ~d" i))))))
         (log (make-broadcast-stream)))
    (ots:stamp proofs :calendars '() :min-calendars 0 :log log)
    (labels ((tips (stamp)
               (if (null (ots:timestamp-ops stamp))
                   (list (ots:timestamp-msg stamp))
                   (loop for (nil . c) in (ots:timestamp-ops stamp) append (tips c)))))
      (let ((all (loop for p in proofs append (tips (ots:detached-timestamp p)))))
        (ok "stamp: every proof reaches the same merkle tip"
            (and all (every (lambda (x) (equalp x (first all))) all)))
        ;; a calendar answers for the tip with a pending attestation (what `submit' merges)
        (let* ((tip-msg (first all))
               (answer (ots:make-timestamp tip-msg)))
          (ots:add-attestation (ots:add-op answer (list :sha256))
                               (ots:make-pending-attestation "https://alice.btc.calendar.opentimestamps.org"))
          (let ((tip (labels ((find-tip (s) (if (null (ots:timestamp-ops s)) s
                                                (find-tip (cdr (first (ots:timestamp-ops s)))))))
                       (find-tip (ots:detached-timestamp (first proofs))))))
            (ots:merge-timestamp tip answer))
          (ok "stamp: the calendar's answer reaches every proof (the tip is shared)"
              (every (lambda (p) (= 1 (length (ots:all-attestations (ots:detached-timestamp p))))) proofs))
          (ok "stamp: each proof writes and reads back unchanged"
              (every (lambda (p) (let ((b (ots:serialize-ots p)))
                                   (equalp (ots:serialize-ots (ots:parse-ots b)) b)))
                     proofs))
          (ok "stamp: a nonce makes two stamps of one digest differ"
              (let* ((d (natrium:sha256 (w:ascii->bytes "same")))
                     (a (ots:detached-for-digest d)) (b (ots:detached-for-digest d)))
                (ots:stamp a :calendars '() :min-calendars 0 :log log)
                (ots:stamp b :calendars '() :min-calendars 0 :log log)
                (not (equalp (tips (ots:detached-timestamp a)) (tips (ots:detached-timestamp b))))))))))

  ;; 7. the calendar whitelist
  (ok "whitelist: the host globbed, scheme / port / path exact"
      (and (ots::whitelisted-p "https://alice.btc.calendar.opentimestamps.org" '("https://*.btc.calendar.opentimestamps.org"))
           (ots::whitelisted-p "https://alice.btc.calendar.opentimestamps.org")
           (not (ots::whitelisted-p "https://evil.com/x.calendar.opentimestamps.org"))
           (not (ots::whitelisted-p "http://alice.btc.calendar.opentimestamps.org"))
           (not (ots::whitelisted-p "https://calendar.opentimestamps.org.evil.com"))
           (not (ots::whitelisted-p "https://alice.btc.calendar.opentimestamps.org:8443"))
           (not (ots::whitelisted-p "https://alice.btc.calendar.opentimestamps.org/x"))))

  ;; 8. the command, in the image (bin/ots calls the same MAIN)
  (flet ((main (&rest args)
           (let* ((out (make-string-output-stream)) (err (make-string-output-stream))
                  (code (let ((*standard-output* out) (*error-output* err))
                          (cl-consensus.ots-cli:main args))))
             (values code (get-output-stream-string out) (get-output-stream-string err)))))
    (ok "ots --help: usage, exit 0"
        (multiple-value-bind (code out) (main "--help") (and (eql code 0) (search "usage: ots" out))))
    (ok "ots with no command: usage on stderr, exit 2" (eql (main) 2))
    (ok "ots frob: exit 2" (eql (main "frob") 2))
    (ok "ots info: the same text as INFO"
        (multiple-value-bind (code out) (main "info" (namestring (vec "hello-world.txt.ots")))
          (and (eql code 0) (string= out (file-string (vec "hello-world.txt.info"))))))
    (ok "ots info on a file that is not a proof: exit 1"
        (eql (main "info" (namestring (vec "hello-world.txt"))) 1))
    (ok "ots verify, a changed file: exit 1, says so"
        (let* ((dir (uiop:ensure-directory-pathname
                     (merge-pathnames (format nil "ots-test-~d" (random 1000000)) (uiop:temporary-directory))))
               (proof (merge-pathnames "hello-world.txt.ots" dir)))
          (ensure-directories-exist dir)
          (unwind-protect
               (progn
                 (with-open-file (o proof :direction :output :element-type '(unsigned-byte 8))
                   (write-sequence (file-octets (vec "hello-world.txt.ots")) o))
                 (with-open-file (o (merge-pathnames "hello-world.txt" dir) :direction :output)
                   (write-string "Hello World?" o))
                 (multiple-value-bind (code out err)
                     (main "verify" "--headers" "/nonexistent/headers.dat" (namestring proof))
                   (declare (ignore out))
                   (and (eql code 1) (search "has changed" err))))
            (uiop:delete-directory-tree dir :validate t))))
    (ok "ots verify, the file unchanged: past the digest check to the headers"
        (multiple-value-bind (code out err)
            (main "verify" "--headers" "/nonexistent/headers.dat" (namestring (vec "hello-world.txt.ots")))
          (declare (ignore out))
          (and (eql code 1) (not (search "has changed" err)) (search "no block header" err)))))

  (format t "~&ots-test: ~d checks, ~d failed~%" *checks* *fails*)
  (zerop *fails*))
