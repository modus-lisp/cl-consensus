;;;; src/ots-cli.lisp — the `ots' command: stamp, upgrade, verify and show OpenTimestamps
;;;; proofs, as the reference client's `ots' does, verifying against this node's headers.
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.  bin/ots quits
;;;; with what it returns, and the tests call it in the image:
;;;; (cl-consensus.ots-cli:main '("info" "x.ots")).

(defpackage #:cl-consensus.ots-cli
  (:use #:cl)
  (:local-nicknames (#:ots #:cl-consensus.ots) (#:chain #:cl-consensus.chain))
  (:export #:main #:usage))

(in-package #:cl-consensus.ots-cli)

(defun usage (stream)
  (format stream "usage: ots [-h | --help] COMMAND ARGS...

OpenTimestamps: prove a file existed by a Bitcoin block, with no trusted party.

commands:
  stamp FILE...         write FILE.ots for each FILE, committed to by the calendars
                        (pending until a calendar's transaction confirms, a few hours)
  upgrade FILE.ots...   ask the proofs' calendars for their Bitcoin attestations; an
                        upgraded proof is written back, the old one kept as FILE.ots.bak
  verify FILE.ots       check FILE (FILE.ots without .ots) against the proof, and the
                        proof's Bitcoin attestations against this node's block headers
  info FILE.ots         print the proof, as the reference client's `ots info' does

options:
  -h, --help            this text
  --calendar URL        stamp/upgrade: use this calendar instead (repeatable)
  --headers FILE        verify: block headers to check against, 80 bytes each from
                        height 1 (default: the node's ~~/.cl-consensus/bitcoind/headers.dat,
                        or $BITCOIND_DATADIR/headers.dat)
"))

(defun fail (code fmt &rest args)
  (format *error-output* "~&ots: ~?~%" fmt args)
  code)

(defun parse-args (args)
  "(values command operands calendars headers) or signals with a message."
  (let ((calendars '()) (headers nil) (operands '()))
    (loop while args
          do (let ((a (pop args)))
               (cond ((string= a "--calendar")
                      (push (or (pop args) (error "--calendar needs a URL")) calendars))
                     ((string= a "--headers")
                      (setf headers (or (pop args) (error "--headers needs a file"))))
                     ((and (> (length a) 1) (char= (char a 0) #\-))
                      (error "unknown option ~a" a))
                     (t (push a operands)))))
    (setf operands (nreverse operands))
    (values (first operands) (rest operands) (nreverse calendars) headers)))

(defun strip-ots (path)
  (let ((n (namestring path)))
    (and (> (length n) 4) (string= ".ots" n :start2 (- (length n) 4))
         (subseq n 0 (- (length n) 4)))))

(defun utc (time)
  (multiple-value-bind (s mi h d mo y) (decode-universal-time (+ time (encode-universal-time 0 0 0 1 1 1970 0)) 0)
    (format nil "~d-~2,'0d-~2,'0d ~2,'0d:~2,'0d:~2,'0d UTC" y mo d h mi s)))

(defun cmd-stamp (files calendars)
  (when (null files) (return-from cmd-stamp (fail 2 "stamp: no files")))
  (dolist (f files)
    (unless (probe-file f) (return-from cmd-stamp (fail 1 "~a: no such file" f)))
    (when (probe-file (concatenate 'string f ".ots"))
      (return-from cmd-stamp (fail 1 "~a.ots exists; not overwriting it" f))))
  (let ((proofs (mapcar #'ots:detached-for-file files)))
    (if calendars
        (ots:stamp proofs :calendars calendars)
        (ots:stamp proofs))
    (loop for f in files for p in proofs
          do (ots:write-ots-file p (concatenate 'string f ".ots"))
             (format t "~a.ots: pending; `ots upgrade' it once a calendar has confirmed (hours)~%" f)))
  0)

(defun cmd-upgrade (files calendars)
  (when (null files) (return-from cmd-upgrade (fail 2 "upgrade: no files")))
  (let ((incomplete 0))
    (dolist (f files)
      (let ((p (ots:read-ots-file f)))
        (cond ((ots:timestamp-complete-p (ots:detached-timestamp p))
               (format t "~a: already complete~%" f))
              ((ots:upgrade p :calendars calendars)
               (let ((bak (concatenate 'string f ".bak")))
                 (when (probe-file bak) (delete-file bak))
                 (rename-file f bak)
                 (ots:write-ots-file p f))
               (format t "~a: upgraded~:[; still pending~;, complete~]~%" f
                       (ots:timestamp-complete-p (ots:detached-timestamp p)))
               (unless (ots:timestamp-complete-p (ots:detached-timestamp p)) (incf incomplete)))
              (t (format t "~a: still pending~%" f) (incf incomplete)))))
    (if (zerop incomplete) 0 1)))

(defun load-headers (path)
  "Load the block headers to verify against.  Returns the tip height, or NIL if none."
  (let ((file (or path (chain:headers-file))))
    (when (probe-file file)
      (format *error-output* "~&ots: loading block headers from ~a~%" (namestring file))
      (let ((*standard-output* (make-broadcast-stream)))
        (chain:load-headers :path file))
      (chain:chain-height))))

(defun cmd-verify (files headers)
  (unless (= (length files) 1) (return-from cmd-verify (fail 2 "verify: one FILE.ots")))
  (let* ((path (first files))
         (proof (ots:read-ots-file path))
         (target (strip-ots path)))
    (if (and target (probe-file target))
        (unless (equalp (ots:digest-file target (ots:detached-hash-op proof)) (ots:detached-digest proof))
          (return-from cmd-verify (fail 1 "~a does not match its proof: the file has changed" target)))
        (format *error-output* "~&ots: ~a not found; checking the proof alone~%" (or target path)))
    (let ((tip (load-headers headers)))
      (handler-case
          (multiple-value-bind (good missing) (ots:verify proof)
            (cond (good
                   (destructuring-bind (height time) (first good)
                     (format t "Success! Bitcoin block ~d attests existence as of ~a~%" height (utc time)))
                   0)
                  (missing
                   (fail 1 "no block header at height ~{~d~^, ~} (headers here reach ~:[none~;~:*~d~]); ~
                           sync the node's headers, or pass --headers" missing tip))
                  (t (fail 1 "the proof is pending: no Bitcoin attestation yet; `ots upgrade' it"))))
        (ots:ots-error (e) (fail 1 "~a" e))))))

(defun main (args)
  (handler-case
      (cond ((or (null args) (intersection args '("-h" "--help") :test #'string=))
             (usage (if args *standard-output* *error-output*))
             (if args 0 2))
            (t (multiple-value-bind (command operands calendars headers) (parse-args args)
                 (cond ((string= command "stamp") (cmd-stamp operands calendars))
                       ((string= command "upgrade") (cmd-upgrade operands calendars))
                       ((string= command "verify") (cmd-verify operands headers))
                       ((string= command "info")
                        (if (= (length operands) 1)
                            (progn (ots:info (ots:read-ots-file (first operands))) 0)
                            (fail 2 "info: one FILE.ots")))
                       (t (format *error-output* "ots: unknown command ~a~%~%" command)
                          (usage *error-output*) 2)))))
    (ots:ots-error (e) (fail 1 "~a" e))
    (error (e) (fail 1 "~a" e))))
