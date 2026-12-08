(import scheme (chicken base) nodecode)

(define client (make-nodecode-client))

(display "Available models:\n")
(let ((models (json-ref (list-models client) "data")))
  (when (vector? models)
    (let loop ((i 0))
      (when (< i (vector-length models))
        (let ((m (vector-ref models i)))
          (print " - " (json-ref m "id") " (" (json-ref m "name") ")"))
        (loop (+ i 1))))))
