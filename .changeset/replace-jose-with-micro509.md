---
"@kjanat/openauth": patch
---

Replace the runtime dependency on `jose` with `micro509`. Existing keys, encrypted cookies and signed tokens keep their formats.

JWT verification now accepts up to 2,097,152 characters per token, 4 KiB per header and 1 MiB per payload. JWT JSON is limited to 64 levels and 65,536 nodes. JWKS documents can contain up to 1,024 keys and 2 MiB of JSON. Parsing rejects duplicate JSON members in tokens and raw JWKS responses.
