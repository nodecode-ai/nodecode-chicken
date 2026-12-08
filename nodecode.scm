(module nodecode
  (;; Constants
   nodecode-version
   nodecode-default-base-url
   nodecode-default-mcp-url
   nodecode-default-site-url
   model-cyber-v1
   model-decide-v1
   model-image-v1

   ;; Client constructor & accessors
   make-nodecode-client
   nodecode-client?
   nodecode-client-base-url
   nodecode-client-mcp-url
   nodecode-client-site-url
   nodecode-client-max-retries
   nodecode-client-retry-delay
   nodecode-client-user-agent

   ;; Security & utility helpers
   validate-endpoint-url
   redact-secrets
   decode-base64

   ;; Error predicates & accessors
   nodecode-error?
   nodecode-auth-error?
   nodecode-balance-error?
   nodecode-rate-limit-error?
   nodecode-server-error?
   nodecode-redirect-error?
   nodecode-mcp-error?
   nodecode-error-status
   nodecode-error-body
   nodecode-error-refill-url
   nodecode-error-retry-after
   nodecode-error-mcp-code

   ;; Inference & account API
   list-models
   get-model
   usage
   chat-completion
   chat
   chat-completion-stream
   decide
   anthropic-messages
   responses
   generate-image
   agent-balance
   list-crypto-coins

   ;; Response helpers
   response-content
   response-reasoning
   delta-content
   delta-reasoning

   ;; Streamable HTTP MCP client
   make-mcp-client
   mcp-client?
   mcp-session-id
   mcp-initialize
   mcp-notify-initialized
   mcp-list-tools
   mcp-call-tool
   mcp-list-resources
   mcp-read-resource
   mcp-ping

   ;; Re-exports from JSON & SSE submodules
   json-encode
   json-decode
   json-ref
   sse-read-event
   sse-for-each-event
   sse-event-type
   sse-event-data
   sse-done?)

  (import scheme
          (chicken base)
          (chicken bitwise)
          (chicken condition)
          (chicken io)
          (chicken irregex)
          (chicken port)
          (chicken process-context)
          (chicken string)
          http-client
          intarweb
          uri-common
          openssl
          srfi-1
          srfi-13
          srfi-18
          (nodecode json)
          (nodecode sse))

  (cond-expand
   (chicken-6
    (import (only (scheme base) make-bytevector bytevector-u8-set! bytevector-length string->utf8 write-bytevector)))
   (else
    (import (only (chicken blob) blob? string->blob))))

  ;; --- Constants ---

  (define nodecode-version "1.0.0")
  (define nodecode-default-base-url "https://api.nodecode.ai/v1")
  (define nodecode-default-mcp-url "https://nodecode.ai/mcp")
  (define nodecode-default-site-url "https://nodecode.ai")

  (define model-cyber-v1 "nodecode-cyber-v1")
  (define model-decide-v1 "nodecode-decide-v1")
  (define model-image-v1 "nodecode-image-v1")

  ;; --- Secret Redaction & URL Validation ---

  (define sk-nc-regex (irregex "sk-nc-[A-Za-z0-9._-]+"))
  (define bearer-regex (irregex "(?i:Bearer[ \\t]+)[A-Za-z0-9._+/=-]+"))

  (define (redact-secrets text)
    (if (not (string? text))
        ""
        (let* ((s1 (irregex-replace/all sk-nc-regex text "sk-nc-[REDACTED]"))
               (s2 (irregex-replace/all bearer-regex s1 "Bearer [REDACTED]")))
          s2)))

  (define (loopback-host? host)
    (and (string? host)
         (let ((h (string-downcase host)))
           (or (string=? h "127.0.0.1")
               (string=? h "localhost")
               (string=? h "::1")
               (string=? h "[::1]")))))

  (define (strip-trailing-slash url)
    (let ((len (string-length url)))
      (if (and (> len 1) (char=? (string-ref url (- len 1)) #\/))
          (strip-trailing-slash (substring url 0 (- len 1)))
          url)))

  (define (validate-endpoint-url url #!key (allow-insecure? #f))
    (unless (and (string? url) (> (string-length url) 0))
      (raise-nodecode-error 'validate-endpoint-url "Endpoint URL must be a non-empty string"))
    (let* ((trimmed (strip-trailing-slash (string-trim-both url)))
           (uri (uri-reference trimmed))
           (scheme (and uri (uri-scheme uri)))
           (host (and uri (uri-host uri))))
      (unless (and uri scheme host)
        (raise-nodecode-error 'validate-endpoint-url
                              (string-append "Invalid endpoint URL: " (redact-secrets trimmed))))
      (cond
       ((eq? scheme 'https) trimmed)
       ((eq? scheme 'http)
        (if (or allow-insecure? (loopback-host? host))
            trimmed
            (raise-nodecode-error
             'validate-endpoint-url
             (string-append "Refusing plain HTTP endpoint for non-loopback host: " host))))
       (else
        (raise-nodecode-error
         'validate-endpoint-url
         (string-append "Unsupported URL scheme (expected https): " (symbol->string scheme)))))))

  ;; --- Condition Hierarchy ---

  (define (raise-nodecode-error loc msg #!key kind status body refill-url retry-after mcp-code)
    (let* ((safe-msg (redact-secrets msg))
           (safe-body (and (string? body) (redact-secrets body)))
           (base (make-property-condition 'exn 'location loc 'message safe-msg 'arguments '()))
           (nc (make-property-condition 'nodecode
                                        'status status
                                        'body safe-body
                                        'refill-url refill-url
                                        'retry-after retry-after
                                        'mcp-code mcp-code)))
      (signal
       (if kind
           (make-composite-condition base nc (make-property-condition kind))
           (make-composite-condition base nc)))))

  (define (nodecode-error? c) (and (condition? c) ((condition-predicate 'nodecode) c)))
  (define (nodecode-auth-error? c) (and (nodecode-error? c) ((condition-predicate 'auth) c)))
  (define (nodecode-balance-error? c) (and (nodecode-error? c) ((condition-predicate 'balance) c)))
  (define (nodecode-rate-limit-error? c) (and (nodecode-error? c) ((condition-predicate 'rate-limit) c)))
  (define (nodecode-server-error? c) (and (nodecode-error? c) ((condition-predicate 'server) c)))
  (define (nodecode-redirect-error? c) (and (nodecode-error? c) ((condition-predicate 'redirect) c)))
  (define (nodecode-mcp-error? c) (and (nodecode-error? c) ((condition-predicate 'mcp) c)))

  (define (nodecode-error-status c) (get-condition-property c 'nodecode 'status #f))
  (define (nodecode-error-body c) (get-condition-property c 'nodecode 'body #f))
  (define (nodecode-error-refill-url c) (get-condition-property c 'nodecode 'refill-url #f))
  (define (nodecode-error-retry-after c) (get-condition-property c 'nodecode 'retry-after #f))
  (define (nodecode-error-mcp-code c) (get-condition-property c 'nodecode 'mcp-code #f))

  ;; --- Client Record ---

  (define-record-type nodecode-client
    (%make-nodecode-client api-key base-url mcp-url site-url max-retries retry-delay user-agent allow-insecure? transport)
    nodecode-client?
    (api-key nodecode-client-api-key)
    (base-url nodecode-client-base-url)
    (mcp-url nodecode-client-mcp-url)
    (site-url nodecode-client-site-url)
    (max-retries nodecode-client-max-retries)
    (retry-delay nodecode-client-retry-delay)
    (user-agent nodecode-client-user-agent)
    (allow-insecure? nodecode-client-allow-insecure?)
    (transport nodecode-client-transport))

  (define (make-nodecode-client #!key
                                (api-key (or (get-environment-variable "NODECODE_API_KEY") ""))
                                (base-url (or (get-environment-variable "NODECODE_BASE_URL")
                                              nodecode-default-base-url))
                                (mcp-url (or (get-environment-variable "NODECODE_MCP_URL")
                                             nodecode-default-mcp-url))
                                (site-url (or (get-environment-variable "NODECODE_SITE_URL")
                                              nodecode-default-site-url))
                                (max-retries 2)
                                (retry-delay 0.5)
                                (user-agent (string-append "nodecode-chicken/" nodecode-version))
                                (allow-insecure? #f)
                                (transport #f))
    (%make-nodecode-client
     (or api-key "")
     (validate-endpoint-url base-url allow-insecure?: allow-insecure?)
     (validate-endpoint-url mcp-url allow-insecure?: allow-insecure?)
     (validate-endpoint-url site-url allow-insecure?: allow-insecure?)
     (max 0 max-retries)
     (max 0.0 retry-delay)
     user-agent
     allow-insecure?
     transport))

  ;; --- Base64 Decoder (RFC 4648) ---

  (define (b64-char-value c)
    (let ((n (char->integer c)))
      (cond
       ((and (>= n 65) (<= n 90)) (- n 65))      ; A-Z -> 0..25
       ((and (>= n 97) (<= n 122)) (- n 71))     ; a-z -> 26..51
       ((and (>= n 48) (<= n 57)) (+ n 4))       ; 0-9 -> 52..61
       ((or (= n 43) (= n 45)) 62)               ; + or -
       ((or (= n 47) (= n 95)) 63)               ; / or _
       (else #f))))

  (define (decode-base64 input)
    (let* ((cleaned
            (call-with-output-string
             (lambda (out)
               (let ((len (string-length input)))
                 (let loop ((i 0))
                   (when (< i len)
                     (let ((c (string-ref input i)))
                       (unless (or (char=? c #\space) (char=? c #\tab)
                                   (char=? c #\newline) (char=? c #\return))
                         (write-char c out)))
                     (loop (+ i 1))))))))
           (len (string-length cleaned)))
      (unless (= (modulo len 4) 0)
        (raise-nodecode-error 'decode-base64 "Invalid base64 length"))
      (let* ((pad (cond
                   ((= len 0) 0)
                   ((and (>= len 2) (char=? (string-ref cleaned (- len 1)) #\=)
                         (char=? (string-ref cleaned (- len 2)) #\=)) 2)
                   ((char=? (string-ref cleaned (- len 1)) #\=) 1)
                   (else 0)))
             (out-len (- (* (quotient len 4) 3) pad)))
        (let ((bytes (make-vector out-len 0)))
          (let loop ((i 0) (j 0))
            (when (< i len)
              (let* ((c0 (string-ref cleaned i))
                     (c1 (string-ref cleaned (+ i 1)))
                     (c2 (string-ref cleaned (+ i 2)))
                     (c3 (string-ref cleaned (+ i 3)))
                     (v0 (b64-char-value c0))
                     (v1 (b64-char-value c1))
                     (v2 (if (char=? c2 #\=) 0 (b64-char-value c2)))
                     (v3 (if (char=? c3 #\=) 0 (b64-char-value c3))))
                (unless (and v0 v1 v2 v3)
                  (raise-nodecode-error 'decode-base64 "Invalid base64 character"))
                (let ((triple (bitwise-ior (arithmetic-shift v0 18)
                                           (arithmetic-shift v1 12)
                                           (arithmetic-shift v2 6)
                                           v3)))
                  (when (< j out-len)
                    (vector-set! bytes j (bitwise-and (arithmetic-shift triple -16) #xff)))
                  (when (< (+ j 1) out-len)
                    (vector-set! bytes (+ j 1) (bitwise-and (arithmetic-shift triple -8) #xff)))
                  (when (< (+ j 2) out-len)
                    (vector-set! bytes (+ j 2) (bitwise-and triple #xff)))))
              (loop (+ i 4) (+ j 3))))
          (cond-expand
           (chicken-6
            (let ((bv (make-bytevector out-len 0)))
              (let loop ((k 0))
                (when (< k out-len)
                  (bytevector-u8-set! bv k (vector-ref bytes k))
                  (loop (+ k 1))))
              bv))
           (else
            (let ((s (make-string out-len)))
              (let loop ((k 0))
                (when (< k out-len)
                  (string-set! s k (integer->char (vector-ref bytes k)))
                  (loop (+ k 1))))
              (string->blob s))))))))

  ;; --- HTTP / Transport Layer ---

  (define (bearer-auth-unparser params)
    (or (alist-ref 'token params) ""))

  (define (header-lookup-ci name alist)
    (let ((target (string-downcase name)))
      (let loop ((xs alist))
        (cond
         ((null? xs) #f)
         ((string=? (string-downcase (caar xs)) target) (cdar xs))
         (else (loop (cdr xs)))))))

  (define (extract-response-headers-alist resp)
    (if (not resp)
        '()
        (let ((hdrs (response-headers resp)))
          (filter-map
           (lambda (pair)
             (let ((key (car pair))
                   (vals (cdr pair)))
               (if (pair? vals)
                   (cons (symbol->string key)
                         (let ((v (get-value (car vals))))
                           (cond
                            ((string? v) v)
                            ((symbol? v) (symbol->string v))
                            ((number? v) (number->string v))
                            (else (with-output-to-string (lambda () (display v)))))))
                   #f)))
           (headers->list hdrs)))))

  (define (build-intarweb-headers client auth-mode extra-headers body-len)
    (let* ((api-key (nodecode-client-api-key client))
           (base-hdrs
            `((user-agent ((,(nodecode-client-user-agent client) #f #f)))
              (connection close)))
           (auth-hdrs
            (cond
             ((and (eq? auth-mode 'bearer) (> (string-length api-key) 0))
              `((authorization #(bearer ((token . ,api-key))))))
             ((and (eq? auth-mode 'anthropic) (> (string-length api-key) 0))
              `((x-api-key ,api-key)
                (anthropic-version "2023-06-01")))
             ((eq? auth-mode 'anthropic)
              `((anthropic-version "2023-06-01")))
             (else '())))
           (len-hdrs
            (if body-len
                `((content-length ,body-len))
                '()))
           (custom-hdrs
            (map (lambda (p)
                   (let ((k (string->symbol (string-downcase (car p))))
                         (v (cdr p)))
                     (if (eq? k 'content-type)
                         `(content-type ,(string->symbol v))
                         `(,k ,v))))
                 extra-headers)))
      (headers (append custom-hdrs len-hdrs auth-hdrs base-hdrs))))

  (define (parse-retry-after hdrs)
    (let ((raw (header-lookup-ci "retry-after" hdrs)))
      (and (string? raw)
           (let ((n (string->number (string-trim-both raw))))
             (and n (>= n 0) n)))))

  (define (parse-error-details body)
    (if (and (string? body) (> (string-length body) 0))
        (condition-case
          (let ((parsed (json-decode body)))
            (let ((msg (or (json-ref parsed "error" "message")
                           (json-ref parsed "message")
                           (and (string? (json-ref parsed "error")) (json-ref parsed "error"))))
                  (refill (or (json-ref parsed "refill_url")
                              (json-ref parsed "error" "refill_url"))))
              (values (or msg body) (and (string? refill) refill))))
          ((exn) (values body #f)))
        (values "" #f)))

  (define (raise-http-status-error loc status hdrs body)
    (let-values (((detail refill) (parse-error-details body)))
      (let* ((retry-after (parse-retry-after hdrs))
             (prefix (string-append "HTTP " (number->string status)))
             (msg (if (> (string-length detail) 0)
                      (string-append prefix ": " detail)
                      prefix)))
        (cond
         ((= status 401)
          (raise-nodecode-error loc msg kind: 'auth status: status body: body))
         ((= status 402)
          (raise-nodecode-error loc msg kind: 'balance status: status body: body refill-url: refill))
         ((= status 429)
          (raise-nodecode-error loc msg kind: 'rate-limit status: status body: body retry-after: retry-after))
         ((and (>= status 300) (< status 400))
          (raise-nodecode-error loc (string-append "Refused HTTP redirect (" (number->string status) ")")
                                kind: 'redirect status: status body: body))
         ((>= status 500)
          (raise-nodecode-error loc msg kind: 'server status: status body: body))
         (else
          (raise-nodecode-error loc msg status: status body: body))))))

  (define (compute-body-payload body-str)
    (if (not body-str)
        (values #f #f)
        (cond-expand
         (chicken-6
          (let ((bv (string->utf8 body-str)))
            (values (bytevector-length bv)
                    (lambda (port) (write-bytevector bv port)))))
         (else
          (values (string-length body-str)
                  (lambda (port) (write-string body-str #f port)))))))

  ;; Perform one HTTP request without retries.
  ;; If stream-handler is #f, returns (values status headers-alist body-string).
  ;; If stream-handler is a procedure (lambda (port status headers-alist) ...),
  ;; invokes it on 2xx responses and returns its result.
  (define (perform-http-once client method url auth-mode extra-headers body-str stream-handler)
    (let ((custom-transport (nodecode-client-transport client)))
      (if custom-transport
          (custom-transport method url auth-mode extra-headers body-str stream-handler)
          (let-values (((body-len body-writer) (compute-body-payload body-str)))
            (parameterize ((max-redirect-depth 0)
                           (max-retry-attempts 0)
                           (authorization-param-subunparsers
                            (cons (cons 'bearer bearer-auth-unparser)
                                  (authorization-param-subunparsers))))
              (let ((req (make-request
                          method: method
                          uri: (uri-reference url)
                          headers: (build-intarweb-headers client auth-mode extra-headers body-len))))
                (condition-case
                  (let-values (((result _uri resp)
                                (call-with-input-request*
                                 req
                                 body-writer
                                 (lambda (port response)
                                   (let ((st (response-code response))
                                         (hdrs (extract-response-headers-alist response)))
                                     (if stream-handler
                                         (stream-handler port st hdrs)
                                         (let ((txt (or (read-string #f port) "")))
                                           (list st hdrs txt))))))))
                    (close-idle-connections!)
                    result)
                  (e (exn http redirect-depth-exceeded)
                     (close-idle-connections!)
                     (let* ((resp (get-condition-property e 'redirect-depth-exceeded 'response #f))
                            (st (or (and resp (response-code resp)) 302)))
                       (raise-nodecode-error 'http-request
                                             (string-append "Refused HTTP redirect (" (number->string st) ")")
                                             kind: 'redirect
                                             status: st)))
                  (e (exn http client-error)
                     (close-idle-connections!)
                     (let* ((resp (get-condition-property e 'client-error 'response #f))
                            (st (or (and resp (response-code resp)) 400))
                            (hdrs (extract-response-headers-alist resp))
                            (body (or (get-condition-property e 'client-error 'body "") "")))
                       (raise-http-status-error 'http-request st hdrs body)))
                  (e (exn http server-error)
                     (close-idle-connections!)
                     (let* ((resp (get-condition-property e 'server-error 'response #f))
                            (st (or (and resp (response-code resp)) 500))
                            (hdrs (extract-response-headers-alist resp))
                            (body (or (get-condition-property e 'server-error 'body "") "")))
                       (raise-http-status-error 'http-request st hdrs body)))
                  (e (exn http unexpected-server-response)
                     (close-idle-connections!)
                     (let* ((resp (get-condition-property e 'unexpected-server-response 'response #f))
                            (st (or (and resp (response-code resp)) 500))
                            (hdrs (extract-response-headers-alist resp))
                            (body (or (get-condition-property e 'unexpected-server-response 'body "") "")))
                       (raise-http-status-error 'http-request st hdrs body)))
                  (e (exn)
                     (close-idle-connections!)
                     (if (nodecode-error? e)
                         (signal e)
                         (raise-nodecode-error
                          'http-request
                          (or (get-condition-property e 'exn 'message #f) "HTTP transport error")))))))))))

  (define (retry-sleep! client attempt retry-after)
    (let ((delay (if (and (number? retry-after) (>= retry-after 0))
                     (min retry-after 30.0)
                     (* (nodecode-client-retry-delay client) (expt 2 attempt)))))
      (when (> delay 0)
        (thread-sleep! delay))))

  (define (request-with-retries client method url auth-mode extra-headers body-str stream-handler)
    (let ((max-retries (nodecode-client-max-retries client)))
      (let loop ((attempt 0))
        (condition-case
          (perform-http-once client method url auth-mode extra-headers body-str stream-handler)
          (e (exn nodecode rate-limit)
             (if (< attempt max-retries)
                 (begin
                   (retry-sleep! client attempt (nodecode-error-retry-after e))
                   (loop (+ attempt 1)))
                 (signal e)))
          (e (exn nodecode server)
             (if (< attempt max-retries)
                 (begin
                   (retry-sleep! client attempt #f)
                   (loop (+ attempt 1)))
                 (signal e)))))))

  (define (api-json-request client method path #!key (auth 'bearer) payload (base 'api) extra-headers)
    (let* ((root (case base
                   ((api) (nodecode-client-base-url client))
                   ((site) (nodecode-client-site-url client))
                   ((raw) "")
                   (else (nodecode-client-base-url client))))
           (url (if (eq? base 'raw) path (string-append root path)))
           (body-str (and payload (json-encode payload)))
           (hdrs (append (if payload '(("content-type" . "application/json")) '())
                         '(("accept" . "application/json"))
                         (or extra-headers '()))))
      (let* ((res (request-with-retries client method url auth hdrs body-str #f))
             (status (car res))
             (resp-hdrs (cadr res))
             (body (caddr res)))
        (if (and (>= status 200) (< status 300))
            (if (> (string-length (string-trim-both body)) 0)
                (json-decode body)
                '())
            (raise-http-status-error 'api-json-request status resp-hdrs body)))))

  ;; --- Payload Helpers ---

  (define (alist-has-key? alist key-str)
    (any (lambda (entry)
           (and (pair? entry)
                (let ((k (car entry)))
                  (or (and (string? k) (string=? k key-str))
                      (and (symbol? k) (string=? (symbol->string k) key-str))))))
         alist))

  (define (alist-set-key alist key-str val)
    (cons (cons key-str val)
          (remove (lambda (entry)
                    (and (pair? entry)
                         (let ((k (car entry)))
                           (or (and (string? k) (string=? k key-str))
                               (and (symbol? k) (string=? (symbol->string k) key-str))))))
                  alist)))

  (define (ensure-default-model payload default-model)
    (if (alist-has-key? payload "model")
        payload
        (cons (cons "model" default-model) payload)))

  ;; --- Inference & Platform API ---

  (define (list-models client)
    (api-json-request client 'GET "/models" auth: 'bearer))

  (define (get-model client model-id)
    (api-json-request client 'GET (string-append "/models/" model-id) auth: 'bearer))

  (define (usage client)
    (api-json-request client 'GET "/usage" auth: 'bearer))

  (define (chat-completion client payload)
    (api-json-request client 'POST "/chat/completions"
                      auth: 'bearer
                      payload: (ensure-default-model payload model-cyber-v1)))

  (define (response-content resp)
    (or (json-ref resp "choices" 0 "message" "content")
        (json-ref resp "output_text")
        (json-ref resp "content" 0 "text")))

  (define (response-reasoning resp)
    (or (json-ref resp "choices" 0 "message" "reasoning_content")
        (json-ref resp "choices" 0 "message" "reasoning")))

  (define (delta-content chunk)
    (json-ref chunk "choices" 0 "delta" "content"))

  (define (delta-reasoning chunk)
    (or (json-ref chunk "choices" 0 "delta" "reasoning_content")
        (json-ref chunk "choices" 0 "delta" "reasoning")))

  (define (chat client prompt #!key (model model-cyber-v1) system max-tokens temperature)
    (let* ((msgs (if system
                     (vector `(("role" . "system") ("content" . ,system))
                             `(("role" . "user") ("content" . ,prompt)))
                     (vector `(("role" . "user") ("content" . ,prompt)))))
           (p0 `(("model" . ,model) ("messages" . ,msgs)))
           (p1 (if max-tokens (cons (cons "max_tokens" max-tokens) p0) p0))
           (p2 (if temperature (cons (cons "temperature" temperature) p1) p1))
           (resp (chat-completion client p2)))
      (response-content resp)))

  (define (chat-completion-stream client payload on-chunk)
    (let* ((p0 (ensure-default-model payload model-cyber-v1))
           (p1 (alist-set-key p0 "stream" #t))
           (url (string-append (nodecode-client-base-url client) "/chat/completions"))
           (body-str (json-encode p1))
           (hdrs '(("content-type" . "application/json")
                   ("accept" . "text/event-stream"))))
      (request-with-retries
       client 'POST url 'bearer hdrs body-str
       (lambda (port status resp-hdrs)
         (unless (and (>= status 200) (< status 300))
           (let ((err-body (or (read-string #f port) "")))
             (raise-http-status-error 'chat-completion-stream status resp-hdrs err-body)))
         (let ((count 0))
           (sse-for-each-event
            port
            (lambda (ev)
              (cond
               ((sse-done? ev) #f)
               (else
                (let ((data (string-trim-both (or (sse-event-data ev) ""))))
                  (when (> (string-length data) 0)
                    (on-chunk (json-decode data))
                    (set! count (+ count 1))))
                #t))))
           count)))))

  (define (decide client payload)
    (api-json-request client 'POST "/chat/completions"
                      auth: 'bearer
                      payload: (ensure-default-model payload model-decide-v1)))

  (define (anthropic-messages client payload)
    (api-json-request client 'POST "/messages"
                      auth: 'anthropic
                      payload: (ensure-default-model payload model-cyber-v1)))

  (define (responses client payload)
    (api-json-request client 'POST "/responses"
                      auth: 'bearer
                      payload: (ensure-default-model payload model-cyber-v1)))

  (define (generate-image client payload)
    (api-json-request client 'POST "/images/generations"
                      auth: 'bearer
                      payload: (ensure-default-model payload model-image-v1)))

  (define (agent-balance client)
    (api-json-request client 'GET "/api/v1/agent/balance" auth: 'bearer base: 'site))

  (define (list-crypto-coins client)
    (api-json-request client 'GET "/api/v1/agent/coins" auth: 'none base: 'site))

  ;; --- Streamable HTTP MCP Client (JSON-RPC 2.0) ---

  (define-record-type mcp-client
    (%make-mcp-client client url session-id next-id)
    mcp-client?
    (client mcp-client-http)
    (url mcp-client-url)
    (session-id mcp-session-id mcp-session-id-set!)
    (next-id mcp-next-id mcp-next-id-set!))

  (define (make-mcp-client client #!key url)
    (%make-mcp-client
     client
     (if url
         (validate-endpoint-url url allow-insecure?: (nodecode-client-allow-insecure? client))
         (nodecode-client-mcp-url client))
     #f
     1))

  (define (mcp-alloc-id! mcp)
    (let ((id (mcp-next-id mcp)))
      (mcp-next-id-set! mcp (+ id 1))
      id))

  (define (mcp-decode-body content-type body)
    (let ((ct (string-downcase (or content-type ""))))
      (if (string-contains ct "text/event-stream")
          (let ((last-msg #f))
            (call-with-input-string
             body
             (lambda (port)
               (sse-for-each-event
                port
                (lambda (ev)
                  (let ((d (string-trim-both (or (sse-event-data ev) ""))))
                    (when (and (> (string-length d) 0) (not (string=? d "[DONE]")))
                      (set! last-msg (json-decode d))))
                  #t))))
            (or last-msg
                (raise-nodecode-error 'mcp-rpc "Empty SSE response from MCP server" kind: 'mcp)))
          (if (> (string-length (string-trim-both body)) 0)
              (json-decode body)
              '()))))

  (define (mcp-send! mcp payload expect-response?)
    (let* ((client (mcp-client-http mcp))
           (sid (mcp-session-id mcp))
           (hdrs (append '(("content-type" . "application/json")
                           ("accept" . "application/json, text/event-stream"))
                         (if sid `(("mcp-session-id" . ,sid)) '())))
           (body-str (json-encode payload)))
      (let* ((res (request-with-retries client 'POST (mcp-client-url mcp) 'bearer hdrs body-str #f))
             (status (car res))
             (resp-hdrs (cadr res))
             (body (caddr res)))
        (let ((new-sid (header-lookup-ci "mcp-session-id" resp-hdrs)))
          (when (and (string? new-sid) (> (string-length new-sid) 0))
            (mcp-session-id-set! mcp new-sid)))
        (unless (and (>= status 200) (< status 300))
          (raise-http-status-error 'mcp-rpc status resp-hdrs body))
        (if (not expect-response?)
            #t
            (let* ((ct (header-lookup-ci "content-type" resp-hdrs))
                   (msg (mcp-decode-body ct body))
                   (err (json-ref msg "error")))
              (if err
                  (raise-nodecode-error
                   'mcp-rpc
                   (or (json-ref err "message") "MCP JSON-RPC error")
                   kind: 'mcp
                   mcp-code: (json-ref err "code")
                   body: body)
                  (json-ref msg "result")))))))

  (define (mcp-rpc! mcp method #!optional params)
    (let* ((id (mcp-alloc-id! mcp))
           (base `(("jsonrpc" . "2.0")
                   ("id" . ,id)
                   ("method" . ,method)))
           (payload (if params (append base `(("params" . ,params))) base)))
      (mcp-send! mcp payload #t)))

  (define (mcp-notify! mcp method #!optional params)
    (let* ((base `(("jsonrpc" . "2.0")
                   ("method" . ,method)))
           (payload (if params (append base `(("params" . ,params))) base)))
      (mcp-send! mcp payload #f)))

  (define (mcp-initialize mcp #!key
                          (client-name "nodecode-chicken")
                          (client-version nodecode-version)
                          (protocol-version "2025-03-26"))
    (mcp-rpc! mcp "initialize"
              `(("protocolVersion" . ,protocol-version)
                ("capabilities" . ())
                ("clientInfo" . (("name" . ,client-name)
                                 ("version" . ,client-version))))))

  (define (mcp-notify-initialized mcp)
    (mcp-notify! mcp "notifications/initialized"))

  (define (mcp-list-tools mcp)
    (mcp-rpc! mcp "tools/list" '()))

  (define (mcp-call-tool mcp name #!optional (arguments '()))
    (mcp-rpc! mcp "tools/call"
              `(("name" . ,name)
                ("arguments" . ,arguments))))

  (define (mcp-list-resources mcp)
    (mcp-rpc! mcp "resources/list" '()))

  (define (mcp-read-resource mcp uri)
    (mcp-rpc! mcp "resources/read" `(("uri" . ,uri))))

  (define (mcp-ping mcp)
    (mcp-rpc! mcp "ping" '())))
