# nodecode (CHICKEN Scheme Egg)

CHICKEN Scheme 5 and CHICKEN Scheme 6 SDK for the [Nodecode](https://nodecode.ai/) inference API and Streamable HTTP MCP endpoint. Supports [Cyber v1](https://nodecode.ai/cyber) (`nodecode-cyber-v1`), Decide v1 (`nodecode-decide-v1`), and Image v1 (`nodecode-image-v1`).

Operated by Foresight Labs (based in the EU) with architectural [Zero Data Retention](https://nodecode.ai/zero-data-retention). Full API reference at [nodecode.ai/docs/cyber](https://nodecode.ai/docs/cyber).

## Features

- **CHICKEN 5 and CHICKEN 6 compatible:** Tested on CHICKEN 5.4.0 and CHICKEN 6.1.0, including portable UTF-8 handling across CHICKEN 5 byte strings and CHICKEN 6 Unicode strings.
- **Self-contained JSON, SSE, and Base64 modules:** Ships `(nodecode json)` (strict RFC 8259 encoder/decoder with UTF-16 surrogate-pair support and `json-ref`), `(nodecode sse)` (incremental Server-Sent Events parser), and RFC 4648 `decode-base64` on top of standard core eggs (`http-client`, `intarweb`, `uri-common`, `openssl`, `srfi-1`, `srfi-13`, `srfi-18`).
- **OpenAI-compatible chat and live SSE streaming:** `chat`, `chat-completion`, and incremental `chat-completion-stream` with `response-content`, `response-reasoning`, `delta-content`, and `delta-reasoning`.
- **Anthropic Messages and OpenAI Responses:** `anthropic-messages` (`x-api-key` + `anthropic-version: 2023-06-01`) and `responses`.
- **Models, usage, routing, images, and agent billing:** `list-models`, `get-model`, `usage`, `decide`, `generate-image`, `decode-base64`, `agent-balance`, and `list-crypto-coins`.
- **Streamable HTTP MCP client:** Stateful JSON-RPC 2.0 over `https://nodecode.ai/mcp` with `Mcp-Session-Id` tracking and both `application/json` and `text/event-stream` response decoding (`mcp-initialize`, `mcp-notify-initialized`, `mcp-list-tools`, `mcp-call-tool`, `mcp-list-resources`, `mcp-read-resource`, `mcp-ping`).
- **Security defaults:** Refuses plain HTTP on non-loopback hosts by default, disables automatic HTTP redirects (`max-redirect-depth 0`) to protect API keys, redacts `sk-nc-...` and `Bearer` secrets from condition messages, and performs zero prompt logging.
- **Typed CHICKEN conditions and retries:** `(exn nodecode auth)` (401), `(exn nodecode balance)` (402 with `refill-url`), `(exn nodecode rate-limit)` (429 with `retry-after`), `(exn nodecode server)` (5xx), `(exn nodecode redirect)`, and `(exn nodecode mcp)`, with automatic exponential backoff retries on 429 and 5xx.

## Installation

Once registered in the CHICKEN egg index:

```sh
chicken-install nodecode
```

Or install directly from source:

```sh
git clone https://github.com/nodecode-ai/nodecode-chicken.git
cd nodecode-chicken
chicken-install -test
```

## Quickstart

Create an API key (`sk-nc-...`) at [nodecode.ai/account/keys](https://nodecode.ai/account/keys) and export `NODECODE_API_KEY`:

```scheme
(import scheme (chicken base) nodecode)

(define client (make-nodecode-client))

;; Concise chat helper (defaults to nodecode-cyber-v1)
(print (chat client "Summarize RFC 9110 caching rules in three bullets."))

;; Streaming SSE chat completion
(chat-completion-stream
 client
 `(("model" . ,model-cyber-v1)
   ("messages" . #((("role" . "user")
                    ("content" . "Explain TLS 1.3 handshake steps.")))))
 (lambda (chunk)
   (let ((piece (delta-content chunk)))
     (when (string? piece)
       (display piece)
       (flush-output)))))
(newline)
```

### Streamable HTTP MCP

```scheme
(import scheme (chicken base) nodecode)

(define client (make-nodecode-client))
(define mcp (make-mcp-client client))

(mcp-initialize mcp)
(mcp-notify-initialized mcp)
(print (mcp-list-tools mcp))
```

## Configuration

| Option / Env Var | Default | Description |
| --- | --- | --- |
| `api-key:` / `NODECODE_API_KEY` | `""` | Bearer / `x-api-key` token (`sk-nc-...`) |
| `base-url:` / `NODECODE_BASE_URL` | `https://api.nodecode.ai/v1` | Inference API base URL |
| `mcp-url:` / `NODECODE_MCP_URL` | `https://nodecode.ai/mcp` | Streamable HTTP MCP endpoint |
| `site-url:` / `NODECODE_SITE_URL` | `https://nodecode.ai` | Agent balance and crypto coins base URL |
| `max-retries:` | `2` | Retries on HTTP 429 and 5xx |
| `retry-delay:` | `0.5` | Base backoff delay in seconds |
| `allow-insecure?:` | `#f` | Permit non-loopback `http://` endpoints |

## Documentation and Links

- Homepage: [nodecode.ai](https://nodecode.ai/)
- Cyber v1 overview: [nodecode.ai/cyber](https://nodecode.ai/cyber)
- API docs: [nodecode.ai/docs/cyber](https://nodecode.ai/docs/cyber)
- Models catalog: [nodecode.ai/docs/models](https://nodecode.ai/docs/models)
- Pricing: [nodecode.ai/docs/pricing](https://nodecode.ai/docs/pricing)
- Zero Data Retention: [nodecode.ai/zero-data-retention](https://nodecode.ai/zero-data-retention)

## License

MIT. Copyright (c) 2026 Foresight Labs.
