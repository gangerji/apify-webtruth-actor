# WebTruth — Domain Intel, Agent Readiness & Citation Verification

Deterministic web-truth tools in one Actor. No LLM in the loop: one run, one JSON answer.

## Modes

### `domain-intel`
Input: `{ "mode": "domain-intel", "domain": "stripe.com" }`

Returns DNS (A/AAAA/MX, email provider, SPF/DMARC), HTTPS validity, tech stack
(Cloudflare, Next.js, Shopify, Stripe, GA4, ...), business meta (title, description,
og:image, social links, public emails), and the redirect chain.

### `agent-readiness`
Input: `{ "mode": "agent-readiness", "url": "https://example.com" }`

GEO / agent-readiness audit: robots.txt AI-crawler policy (GPTBot, ClaudeBot,
PerplexityBot, Google-Extended, CCBot, ...), llms.txt status, `/.well-known/`
files, sitemap, JSON-LD structured data, meta tags — rolled into a 0–100 score
with grade and actionable fixes.

### `verify-citations`
Input:
```json
{ "mode": "verify-citations",
  "citations": [{ "url": "https://example.com", "claim_or_quote": "Example Domain" }] }
```
Up to 10 citations. Each result: `verified` / `partial` / `not_found` / `dead_url`,
token match score, matched snippet, page title, final URL after redirects.

### `verify-academic`
Input (one of):
```json
{ "mode": "verify-academic", "doi": "10.1038/nature12373" }
{ "mode": "verify-academic", "arxiv_id": "1706.03762" }
{ "mode": "verify-academic", "citation": "Vaswani et al. (2017). Attention Is All You Need. arXiv:1706.03762" }
{ "mode": "verify-academic", "title": "Attention Is All You Need", "authors": ["Vaswani", "Shazeer"], "year": 2017 }
{ "mode": "verify-academic", "items": [{ "doi": "10.1038/nature12373" }, { "arxiv_id": "1706.03762" }] }
```
Academic citation verification against Crossref, OpenAlex, and the arXiv API:
DOI/arXiv existence, title/author/year match, and retraction/correction check.
Each result: `verified` / `mismatch` / `fabricated-likely` / `unreachable`,
confidence, matched record, `retracted`/`corrected` flags, per-check detail and
fixes. Batch `items` accepts up to 5 entries (extra entries are ignored) and
returns a summary plus per-item results. Note `items` here holds academic
entries — it is not the `citations` field used by `verify-citations`.
Network failure alone never yields `fabricated-likely`; that verdict requires
the registries to actually answer "not found".

## Output
Results are pushed to the dataset and saved as `OUTPUT` in the key-value store.

## Safety
Private, loopback, link-local, and cloud-metadata hosts (e.g. `127.0.0.1`,
`169.254.169.254`, `localhost`) are blocked, including on every redirect hop
and via DNS-rebinding checks on resolved A/AAAA records.

## Notes
- SSL result means the HTTPS handshake succeeded; certificate issuer/expiry are not checked.
- Also available as an x402/MCP API for AI agents: https://webtruth.carisdevil.workers.dev

## Pricing (pay per event)

Charged only on success: `Actor.charge()` is called after the result is stored. Input errors, blocked hosts, and failed runs are never charged.

Define these events in Apify Console (Publication > Monetization > Pay per event) with prices matching the event names used in code:

| Event | Trigger | Suggested price |
| --- | --- | --- |
| `domain-intel` | Successful domain-intel result | $0.01 |
| `agent-readiness` | Successful agent-readiness result | $0.015 |
| `verify-citations` | Successful verify-citations result | $0.02 |
| `verify-academic` | Successful verify-academic result | $0.02 |

> **Deployment hold (v1.1):** the `verify-academic` mode is prepared locally
> only. Do not deploy or publish this version until the Apify listing checks
> for this Actor have finished, and create the `verify-academic` pay-per-event
> ($0.02) in Apify Console before the first paid run.
