;;;; inspect/cli-test.lisp — the cl-consensus command's argument handling, in the image.
;;;;
;;;; Calls CL-CONSENSUS.CLI:MAIN the way bin/cl-consensus does, minus the process: no peer
;;;; is contacted, because every case here returns before the node starts.

(defpackage #:cl-consensus.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-consensus.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (cl-consensus.cli:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-consensus command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-consensus" out)))))
      (multiple-value-bind (code out err) (call "--bogus")
        (check "an unknown option: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-consensus" err))))
      (multiple-value-bind (code) (call "extra")
        (check "an argument: exit 2" (eql code 2))))
    (when (plusp fails) (error "cl-consensus command: ~d failures" fails))
    t))
