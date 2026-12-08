(import scheme
        (chicken base)
        (chicken condition)
        (chicken io)
        (chicken port)
        (chicken string)
        (chicken tcp)
        srfi-13
        srfi-18
        test
        nodecode)

(cond-expand
 (chicken-6
  (import (only (scheme base) bytevector? bytevector-length bytevector-u8-ref utf8->string string->utf8)))
 (else
  (import (only (chicken blob) blob? blob-size blob->string))))

;; --- Pure-Scheme Loopback HTTP/1.1 Test Server ---

(define (read-http-request in)
  (let ((req-line (read-line in)))
    (if (eof-object? req-line)
        (values #f #f '() "")
        (let* ((parts (string-split (string-trim-both req-line) " "))
               (method (car parts))
               (path (cadr parts)))
          (let hloop ((hdrs '()))
            (let ((line (read-line in)))
              (if (or (eof-object? line) (string=? (string-trim-both line) ""))
                  (let* ((cl-str (let find ((xs hdrs))
                                   (cond ((null? xs) #f)
                                         ((string-ci=? (caar xs) "content-length") (cdar xs))
                                         (else (find (cdr xs))))))
                         (cl (and cl-str (string->number (string-trim-both cl-str))))
                         (body (if (and cl (> cl 0))
                                   (read-string cl in)
                                   "")))
                    (values method path (reverse hdrs) (or body "")))
                  (let ((colon (string-index line #\:)))
                    (if colon
                        (hloop (cons (cons (string-trim-both (substring line 0 colon))
                                           (string-trim-both (substring line (+ colon 1))))
                                     hdrs))
                        (hloop hdrs))))))))))

(define (write-http-response out status reason hdrs body)
  (let ((body-len (cond-expand
                   (chicken-6 (bytevector-length (string->utf8 body)))
                   (else (string-length body)))))
    (display (string-append "HTTP/1.1 " (number->string status) " " reason "\r\n") out)
    (for-each (lambda (h)
                (display (string-append (car h) ": " (cdr h) "\r\n") out))
              hdrs)
    (unless (any (lambda (h) (string-ci=? (car h) "transfer-encoding")) hdrs)
      (display (string-append "Content-Length: " (number->string body-len) "\r\n") out))
    (display "Connection: close\r\n\r\n" out)
    (display body out)
    (flush-output out)))

(define (any pred lst)
  (cond ((null? lst) #f)
        ((pred (car lst)) #t)
        (else (any pred (cdr lst)))))

(define (hdr-get hdrs name)
  (let loop ((xs hdrs))
    (cond ((null? xs) #f)
          ((string-ci=? (caar xs) name) (cdar xs))
          (else (loop (cdr xs))))))

(define (start-mock-server handler)
  (let* ((listener (tcp-listen 0 16 "127.0.0.1"))
         (port (tcp-listener-port listener))
         (running? #t)
         (srv-thread
          (thread-start!
           (make-thread
            (lambda ()
              (let loop ()
                (when running?
                  (condition-case
                    (let-values (((in out) (tcp-accept listener)))
                      (condition-case
                        (let-values (((method path hdrs body) (read-http-request in)))
                          (when method
                            (handler method path hdrs body out)))
                        ((exn) #f))
                      (ignore-errors-close in out))
                    ((exn) #f))
                  (loop))))))))
    (values port
            (lambda ()
              (set! running? #f)
              (condition-case (tcp-close listener) ((exn) #f))))))

(define (ignore-errors-close in out)
  (condition-case (close-input-port in) ((exn) #f))
  (condition-case (close-output-port out) ((exn) #f)))

;; --- Test Suite ---

(test-begin "nodecode")

(test-group "json-codec"
  (test "round-trip nested object, vector, bool, null, escapes"
        '(("a" . 42)
          ("b" . #t)
          ("c" . #f)
          ("d" . null)
          ("e" . #(1 "two\n\"\\" -3.5))
          ("f" . ()))
        (json-decode
         (json-encode
          '((a . 42)
            (b . #t)
            (c . #f)
            (d . null)
            (e . #(1 "two\n\"\\" -3.5))
            (f . ())))))

  (test "unicode escapes including UTF-16 surrogate pair"
        "café 🚀"
        (json-decode "\"caf\\u00e9 \\uD83D\\uDE80\""))

  (test "json-ref traverses objects and vectors"
        "cyber-ok"
        (json-ref '(("choices" . #((("message" . (("content" . "cyber-ok")))))))
                  "choices" 0 "message" "content"))

  (test-error "invalid trailing garbage rejected"
              (json-decode "{\"ok\":true} trailing")))

(test-group "security-and-base64"
  (test "HTTPS endpoint accepted"
        "https://api.nodecode.ai/v1"
        (validate-endpoint-url "https://api.nodecode.ai/v1/"))

  (test "loopback HTTP accepted"
        "http://127.0.0.1:8080/v1"
        (validate-endpoint-url "http://127.0.0.1:8080/v1/"))

  (test-error "non-loopback plain HTTP refused by default"
              (validate-endpoint-url "http://api.example.com/v1"))

  (test "secret redaction strips sk-nc and Bearer tokens"
        "failed for sk-nc-[REDACTED] with Bearer [REDACTED]"
        (redact-secrets "failed for sk-nc-secret12345 with Bearer tok_abcdef99"))

  (test "base64 decodes large 12KB payload without stack overflow"
        12000
        (let* ((b64 (apply string-append (let loop ((n 4000) (acc '())) (if (= n 0) acc (loop (- n 1) (cons "QUJD" acc))))))
               (raw (decode-base64 b64)))
          (cond-expand
           (chicken-6 (bytevector-length raw))
           (else (blob-size raw)))))

  (test "base64 decodes PNG-style bytes"
        "nodecode!"
        (let ((raw (decode-base64 "bm9kZWNvZGUh")))
          (cond-expand
           (chicken-6 (utf8->string raw))
           (else (blob->string raw))))))

(test-group "wire-http-and-mcp"
  (let* ((retry-hits 0)
         (server-err-hits 0)
         (last-anthropic-key #f)
         (last-anthropic-ver #f)
         (last-mcp-sid #f)
         (handler
          (lambda (method path hdrs body out)
            (cond
             ((and (string=? method "GET") (string=? path "/v1/models"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode
                '(("object" . "list")
                  ("data" . #((("id" . "nodecode-cyber-v1") ("context_length" . 1048576))
                              (("id" . "nodecode-decide-v1") ("context_length" . 32768))
                              (("id" . "nodecode-image-v1"))))))))

             ((and (string=? method "GET") (string=? path "/v1/models/nodecode-cyber-v1"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("id" . "nodecode-cyber-v1") ("owned_by" . "nodecode")))))

             ((and (string=? method "GET") (string=? path "/v1/usage"))
              (let ((auth (hdr-get hdrs "authorization")))
                (if (and auth (string=? auth "Bearer sk-nc-test-key"))
                    (write-http-response
                     out 200 "OK"
                     '(("Content-Type" . "application/json"))
                     (json-encode '(("balance_usd" . 12.5))))
                    (write-http-response
                     out 401 "Unauthorized"
                     '(("Content-Type" . "application/json"))
                     (json-encode '(("error" . (("message" . "Invalid key sk-nc-leak-test")))))))))

             ((and (string=? method "POST") (string=? path "/v1/chat/completions"))
              (let* ((req (json-decode body))
                     (model (json-ref req "model"))
                     (stream? (json-ref req "stream"))
                     (user-msg (or (json-ref req "messages" 0 "content") "")))
                (cond
                 ((string=? user-msg "trigger-402")
                  (write-http-response
                   out 402 "Payment Required"
                   '(("Content-Type" . "application/json"))
                   (json-encode '(("error" . (("message" . "Insufficient balance")
                                              ("refill_url" . "https://nodecode.ai/account/billing")))))))
                 ((string=? user-msg "trigger-429")
                  (set! retry-hits (+ retry-hits 1))
                  (if (= retry-hits 1)
                      (write-http-response
                       out 429 "Too Many Requests"
                       '(("Content-Type" . "application/json") ("Retry-After" . "0"))
                       (json-encode '(("error" . (("message" . "Slow down"))))))
                      (write-http-response
                       out 200 "OK"
                       '(("Content-Type" . "application/json"))
                       (json-encode '(("choices" . #((("message" . (("content" . "recovered-after-429")))))))))))
                 ((string=? user-msg "trigger-500")
                  (set! server-err-hits (+ server-err-hits 1))
                  (if (= server-err-hits 1)
                      (write-http-response
                       out 503 "Service Unavailable"
                       '(("Content-Type" . "application/json"))
                       (json-encode '(("error" . (("message" . "Transient upstream error"))))))
                      (write-http-response
                       out 200 "OK"
                       '(("Content-Type" . "application/json"))
                       (json-encode '(("choices" . #((("message" . (("content" . "recovered-after-503")))))))))))
                 ((string=? user-msg "trigger-302")
                  (write-http-response
                   out 302 "Found"
                   '(("Location" . "https://evil.example/steal-key"))
                   ""))
                 ((eq? stream? #t)
                  (let ((chunk1 "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"plan \"}}]}\n\n")
                        (chunk2 "data: {\"choices\":[{\"delta\":{\"content\":\"café \"}}]}\n\n")
                        (chunk3 "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
                        (chunk4 "data: [DONE]\n\n"))
                    (write-http-response
                     out 200 "OK"
                     '(("Content-Type" . "text/event-stream"))
                     (string-append chunk1 chunk2 chunk3 chunk4))))
                 (else
                  (write-http-response
                   out 200 "OK"
                   '(("Content-Type" . "application/json"))
                   (json-encode
                    `(("model" . ,model)
                      ("choices" . #((("message" . (("role" . "assistant")
                                                    ("reasoning_content" . "checked")
                                                    ("content" . ,(string-append "echo:" user-msg))))))))))))))

             ((and (string=? method "POST") (string=? path "/v1/messages"))
              (set! last-anthropic-key (hdr-get hdrs "x-api-key"))
              (set! last-anthropic-ver (hdr-get hdrs "anthropic-version"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("id" . "msg_1") ("content" . #((("type" . "text") ("text" . "anthropic-ok"))))))))

             ((and (string=? method "POST") (string=? path "/v1/responses"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("id" . "resp_1") ("output_text" . "responses-ok")))))

             ((and (string=? method "POST") (string=? path "/v1/images/generations"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("data" . #((("b64_json" . "aW1hZ2UtYnl0ZXM="))))))))

             ((and (string=? method "GET") (string=? path "/api/v1/agent/coins"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("coins" . #("USDC" "BTC" "ETH"))))))

             ((and (string=? method "GET") (string=? path "/api/v1/agent/balance"))
              (write-http-response
               out 200 "OK"
               '(("Content-Type" . "application/json"))
               (json-encode '(("balance_cents" . 2500)))))

             ((and (string=? method "POST") (string=? path "/mcp"))
              (let* ((rpc (json-decode body))
                     (m (json-ref rpc "method"))
                     (id (json-ref rpc "id")))
                (set! last-mcp-sid (hdr-get hdrs "mcp-session-id"))
                (cond
                 ((string=? m "initialize")
                  (write-http-response
                   out 200 "OK"
                   '(("Content-Type" . "application/json")
                     ("Mcp-Session-Id" . "sess-42"))
                   (json-encode `(("jsonrpc" . "2.0")
                                  ("id" . ,id)
                                  ("result" . (("serverInfo" . (("name" . "nodecode") ("version" . "1.0.0")))))))))
                 ((string=? m "notifications/initialized")
                  (write-http-response out 202 "Accepted" '() ""))
                 ((string=? m "tools/list")
                  ;; Return as text/event-stream to exercise SSE MCP decoding too
                  (write-http-response
                   out 200 "OK"
                   '(("Content-Type" . "text/event-stream"))
                   (string-append
                    "event: message\ndata: "
                    (json-encode `(("jsonrpc" . "2.0")
                                   ("id" . ,id)
                                   ("result" . (("tools" . #((("name" . "cyber_scan"))))))))
                    "\n\n")))
                 ((string=? m "tools/call")
                  (write-http-response
                   out 200 "OK"
                   '(("Content-Type" . "application/json"))
                   (json-encode `(("jsonrpc" . "2.0")
                                  ("id" . ,id)
                                  ("error" . (("code" . -32602) ("message" . "Unknown tool")))))))
                 (else
                  (write-http-response
                   out 200 "OK"
                   '(("Content-Type" . "application/json"))
                   (json-encode `(("jsonrpc" . "2.0") ("id" . ,id) ("result" . ()))))))))

             (else
              (write-http-response out 404 "Not Found" '() "not found"))))))

    (let-values (((port stop!) (start-mock-server handler)))
      (let* ((base (string-append "http://127.0.0.1:" (number->string port) "/v1"))
             (site (string-append "http://127.0.0.1:" (number->string port)))
             (mcp-url (string-append site "/mcp"))
             (client (make-nodecode-client api-key: "sk-nc-test-key"
                                           base-url: base
                                           site-url: site
                                           mcp-url: mcp-url
                                           retry-delay: 0.01))
             (bad-client (make-nodecode-client api-key: "sk-nc-wrong"
                                               base-url: base
                                               site-url: site
                                               mcp-url: mcp-url
                                               max-retries: 0)))

        (test "list-models returns 3 models"
              3
              (vector-length (json-ref (list-models client) "data")))

        (test "get-model returns model id"
              "nodecode-cyber-v1"
              (json-ref (get-model client model-cyber-v1) "id"))

        (test "usage authenticates with Bearer header"
              12.5
              (json-ref (usage client) "balance_usd"))

        (test "401 raises auth error with redacted secret"
              '(#t 401 #f)
              (condition-case
                (begin (usage bad-client) 'no-error)
                (e (exn nodecode auth)
                   (list (nodecode-auth-error? e)
                         (nodecode-error-status e)
                         (string-contains (get-condition-property e 'exn 'message "") "sk-nc-leak-test")))))

        (test "chat helper echoes UTF-8 prompt"
              "echo:héllo cyber"
              (chat client "héllo cyber"))

        (test "chat-completion extracts reasoning and content"
              '("checked" "echo:audit")
              (let ((r (chat-completion client
                                        '(("messages" . #((("role" . "user") ("content" . "audit"))))))))
                (list (response-reasoning r) (response-content r))))

        (test "decide defaults to nodecode-decide-v1"
              model-decide-v1
              (json-ref (decide client '(("messages" . #((("role" . "user") ("content" . "ok")))))) "model"))

        (test "chat-completion-stream parses incremental SSE + UTF-8"
              '(3 "plan " "café ok")
              (let ((reasoning "") (content ""))
                (let ((n (chat-completion-stream
                          client
                          '(("messages" . #((("role" . "user") ("content" . "stream")))))
                          (lambda (chunk)
                            (let ((r (delta-reasoning chunk))
                                  (c (delta-content chunk)))
                              (when (string? r) (set! reasoning (string-append reasoning r)))
                              (when (string? c) (set! content (string-append content c))))))))
                  (list n reasoning content))))

        (test "402 raises balance error with refill-url"
              '(#t 402 "https://nodecode.ai/account/billing")
              (condition-case
                (begin (chat client "trigger-402") 'no-error)
                (e (exn nodecode balance)
                   (list (nodecode-balance-error? e)
                         (nodecode-error-status e)
                         (nodecode-error-refill-url e)))))

        (test "503 retries and recovers cleanly"
              "recovered-after-503"
              (chat client "trigger-500"))

        (test "429 retries and recovers cleanly"
              "recovered-after-429"
              (chat client "trigger-429"))

        (test "302 redirect is refused to protect API keys"
              #t
              (condition-case
                (begin (chat client "trigger-302") #f)
                (e (exn nodecode redirect) (nodecode-redirect-error? e))))

        (test "anthropic-messages sends x-api-key and anthropic-version"
              '("anthropic-ok" "sk-nc-test-key" "2023-06-01")
              (let ((r (anthropic-messages client '(("max_tokens" . 64)
                                                    ("messages" . #((("role" . "user") ("content" . "hi"))))))))
                (list (response-content r) last-anthropic-key last-anthropic-ver)))

        (test "responses endpoint decodes output_text"
              "responses-ok"
              (response-content (responses client '(("input" . "ping")))))

        (test "generate-image + decode-base64"
              "image-bytes"
              (let* ((r (generate-image client '(("prompt" . "voxel whale"))))
                     (raw (decode-base64 (json-ref r "data" 0 "b64_json"))))
                (cond-expand
                 (chicken-6 (utf8->string raw))
                 (else (blob->string raw)))))

        (test "list-crypto-coins and agent-balance"
              '(3 2500)
              (list (vector-length (json-ref (list-crypto-coins client) "coins"))
                    (json-ref (agent-balance client) "balance_cents")))

        (let ((mcp (make-mcp-client client)))
          (test "mcp-initialize captures Mcp-Session-Id"
                '("nodecode" "sess-42")
                (let ((res (mcp-initialize mcp)))
                  (list (json-ref res "serverInfo" "name")
                        (mcp-session-id mcp))))

          (test "mcp-notify-initialized returns #t"
                #t
                (mcp-notify-initialized mcp))

          (test "mcp-list-tools threads session header and decodes SSE"
                '("sess-42" "cyber_scan")
                (let ((res (mcp-list-tools mcp)))
                  (list last-mcp-sid (json-ref res "tools" 0 "name"))))

          (test "mcp-call-tool surfaces JSON-RPC error condition"
                '(#t -32602)
                (condition-case
                  (begin (mcp-call-tool mcp "missing" '()) 'no-error)
                  (e (exn nodecode mcp)
                     (list (nodecode-mcp-error? e)
                           (nodecode-error-mcp-code e))))))

        (stop!)))))

(test-end "nodecode")
(test-exit)
