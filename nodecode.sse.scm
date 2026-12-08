(module (nodecode sse)
  (sse-read-event
   sse-for-each-event
   sse-event-type
   sse-event-data
   sse-event-id
   sse-event-retry
   sse-done?)

  (import scheme
          (chicken base)
          (chicken io)
          (chicken string)
          srfi-13)

  (define (strip-cr line)
    (let ((len (string-length line)))
      (if (and (> len 0) (char=? (string-ref line (- len 1)) #\return))
          (substring line 0 (- len 1))
          line)))

  (define (sse-event-type ev) (alist-ref 'event ev))
  (define (sse-event-data ev) (alist-ref 'data ev))
  (define (sse-event-id ev) (alist-ref 'id ev))
  (define (sse-event-retry ev) (alist-ref 'retry ev))

  (define (sse-done? ev)
    (let ((d (sse-event-data ev)))
      (and (string? d) (string=? (string-trim-both d) "[DONE]"))))

  (define (build-event event-type data-lines event-id retry-ms)
    (if (null? data-lines)
        #f
        `((event . ,(or event-type "message"))
          (data  . ,(string-intersperse (reverse data-lines) "\n"))
          (id    . ,event-id)
          (retry . ,retry-ms))))

  (define (parse-field line)
    (let ((idx (string-index line #\:)))
      (if idx
          (let* ((field (substring line 0 idx))
                 (raw (substring line (+ idx 1)))
                 (val (if (and (> (string-length raw) 0)
                               (char=? (string-ref raw 0) #\space))
                          (substring raw 1)
                          raw)))
            (values field val))
          (values line ""))))

  (define (sse-read-event port)
    (let loop ((event-type #f) (data-lines '()) (event-id #f) (retry-ms #f))
      (let ((raw-line (read-line port)))
        (cond
         ((eof-object? raw-line)
          (or (build-event event-type data-lines event-id retry-ms)
              #!eof))
         (else
          (let ((line (strip-cr raw-line)))
            (cond
             ((string=? line "")
              (let ((ev (build-event event-type data-lines event-id retry-ms)))
                (if ev
                    ev
                    (loop #f '() #f #f))))
             ((char=? (string-ref line 0) #\:)
              ;; SSE comment line
              (loop event-type data-lines event-id retry-ms))
             (else
              (let-values (((field val) (parse-field line)))
                (cond
                 ((string=? field "data")
                  (loop event-type (cons val data-lines) event-id retry-ms))
                 ((string=? field "event")
                  (loop val data-lines event-id retry-ms))
                 ((string=? field "id")
                  (loop event-type data-lines val retry-ms))
                 ((string=? field "retry")
                  (loop event-type data-lines event-id (string->number val)))
                 (else
                  (loop event-type data-lines event-id retry-ms))))))))))))

  (define (sse-for-each-event port proc)
    (let loop ()
      (let ((ev (sse-read-event port)))
        (unless (eof-object? ev)
          (let ((continue? (proc ev)))
            (when continue?
              (loop))))))))
