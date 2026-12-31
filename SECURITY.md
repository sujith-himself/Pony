# Security Policy

## Reporting a Vulnerability

If you discover a security issue (for example, an SSRF bypass in URL scanning or a denial-of-service regex), please report it privately to `contact@sujith.tech` with reproduction steps rather than opening a public issue.

## Scope & Safe Usage

- `pony` blocks loopback, private, link-local, multicast, and reserved IP ranges by default when fetching URLs (including across HTTP redirects). Pass `--allow-private` only when intentionally scanning local services you control.
- `pony` is a static/heuristic scanner for untrusted text before it enters LLM prompts or RAG pipelines. It does not replace sandboxing, least-privilege tool permissions, or output validation.
