// WebTruth core logic ported from Cloudflare Worker (x402 payment excluded).
const UA = "WebTruth-Apify-Actor/1.0";

// ---------- SSRF guard ----------
// Block loopback/private/link-local/metadata/reserved hosts before any fetch,
// and re-check every redirect hop (fetchChain) plus resolved A/AAAA records.
function isPrivateIPv4(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  if ([+m[1], +m[2], +m[3], +m[4]].some((n) => n > 255)) return true; // malformed: block
  return a === 0 || a === 10 || a === 127 ||               // this-host, private, loopback
    (a === 169 && b === 254) ||                            // link-local + cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||                   // private
    (a === 192 && b === 168) ||                            // private
    (a === 100 && b >= 64 && b <= 127) ||                  // CGNAT shared space
    (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || // special / benchmarking
    (a === 192 && b === 2) || (a === 198 && b === 51) || (a === 203 && b === 113) || // TEST-NETs
    a >= 224;                                              // multicast + reserved + broadcast
}
function isPrivateIPv6(host) {
  let h = host.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIPv4(mapped[1]);
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isPrivateIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (h === "::" || h === "::1") return true;
  const first = parseInt(h.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return true;            // fc00::/7 unique-local
  if ((first & 0xffc0) === 0xfe80) return true;            // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true;            // multicast
  if (h.startsWith("2001:db8:") || h === "2001:db8::") return true; // documentation
  if (h.startsWith("64:ff9b:")) return true;               // NAT64 translation of embedded IPv4
  return false;
}
function assertPublicHost(hostname, original) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const blocked =
    !host || host === "localhost" || host.endsWith(".localhost") ||
    host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") ||
    isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host));
  if (blocked) throw new Error(`blocked private or metadata host: ${original ?? host}`);
  return host;
}
function normalizeDomain(input) {
  let s = String(input ?? "").trim().toLowerCase();
  s = s.replace(/^https?:\/\//, "").replace(/^www\./, "");
  s = s.split("/")[0].split("?")[0].split("#")[0].split("@").pop();
  s = s.replace(/:\d+$/, "").replace(/\.$/, "");
  assertPublicHost(s, input);
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s))
    throw new Error(`invalid domain: ${input}`);
  return s;
}
function normalizeUrl(input) {
  let s = String(input ?? "").trim();
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  const u = new URL(s);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error(`unsupported protocol: ${input}`);
  assertPublicHost(u.hostname, input);
  return u;
}
async function fetchTimeout(url, opts = {}, ms = 10000) {
  return fetch(url, {
    ...opts,
    headers: { "User-Agent": UA, Accept: "*/*", ...(opts.headers || {}) },
    signal: AbortSignal.timeout(ms),
  });
}
// Follow redirects manually, recording the chain. Returns {resp, chain, finalUrl}
async function fetchChain(startUrl, opts = {}, ms = 10000, maxHops = 5) {
  const chain = [];
  let current = startUrl;
  for (let hop = 0; hop <= maxHops; hop++) {
    const hopUrl = new URL(current);
    assertPublicHost(hopUrl.hostname, current);
    await assertResolvedPublic(hopUrl.hostname);
    const resp = await fetchTimeout(current, { ...opts, redirect: "manual" }, ms);
    chain.push({ url: current, status: resp.status });
    const loc = resp.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(resp.status) && loc && hop < maxHops) {
      current = new URL(loc, current).toString();
      continue;
    }
    return { resp, chain, finalUrl: current };
  }
  throw new Error("too many redirects");
}
async function readTextCapped(resp, cap = 600000) {
  const buf = await resp.arrayBuffer();
  const slice = buf.byteLength > cap ? buf.slice(0, cap) : buf;
  return new TextDecoder("utf-8", { fatal: false }).decode(slice);
}
function stripHtml(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, " ")
    .trim();
}
function metaContent(html, key) {
  const re = new RegExp(
    `<meta[^>]+(?:name|property)=["']${key}["'][^>]*>`, "i");
  const tag = html.match(re)?.[0];
  if (!tag) return null;
  return tag.match(/content=["']([^"']*)["']/i)?.[1]?.trim() || null;
}

// ---------- DNS over HTTPS ----------
async function dnsQuery(name, type) {
  try {
    const r = await fetchTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { Accept: "application/dns-json" } }, 6000);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ""));
  } catch { return []; }
}
// DNS-rebinding guard: if the hostname resolves (via DoH) to any private
// address, refuse to fetch it. IP literals are already checked directly.
async function assertResolvedPublic(hostname) {
  if (/^[\d.]+$/.test(hostname) || hostname.includes(":")) return;
  const [a, aaaa] = await Promise.all([dnsQuery(hostname, "A"), dnsQuery(hostname, "AAAA")]);
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
}
function emailProvider(mx) {
  const joined = mx.join(" ").toLowerCase();
  if (!mx.length) return "none";
  if (/google|googlemail|aspmx/.test(joined)) return "google_workspace";
  if (/outlook|microsoft|protection\.outlook/.test(joined)) return "microsoft_365";
  if (/zoho/.test(joined)) return "zoho";
  if (/protonmail|proton\.me/.test(joined)) return "proton";
  if (/amazonses|awsapps/.test(joined)) return "amazon";
  return "custom";
}

// ---------- tech stack signatures ----------
const TECH_SIGNATURES = [
  ["Cloudflare", (h, html) => h.includes("cloudflare") || html.includes("cdn-cgi")],
  ["Vercel", (h) => h.includes("vercel")],
  ["Netlify", (h) => h.includes("netlify")],
  ["AWS", (h) => /amazon|cloudfront|awselb/.test(h)],
  ["Nginx", (h) => h.includes("nginx")],
  ["Apache", (h) => h.includes("apache")],
  ["Shopify", (h, html) => h.includes("shopify") || html.includes("cdn.shopify.com")],
  ["WordPress", (h, html) => html.includes("wp-content") || html.includes("wp-includes")],
  ["Next.js", (h, html) => html.includes("__next") || html.includes("/_next/")],
  ["React", (h, html) => html.includes("react") && (html.includes("data-reactroot") || html.includes("__next") || html.includes("react-dom"))],
  ["Vue.js", (h, html) => html.includes("__vue__") || html.includes("vue.js") || html.includes("vue.global")],
  ["Nuxt", (h, html) => html.includes("__nuxt")],
  ["Svelte", (h, html) => html.includes("svelte")],
  ["Tailwind CSS", (h, html) => html.includes("tailwind")],
  ["Stripe", (h, html) => html.includes("js.stripe.com") || html.includes("stripe.com/v3")],
  ["Google Analytics 4", (h, html) => /gtag\(|googletagmanager\.com\/gtag|G-[A-Z0-9]{6,}/.test(html)],
  ["Google Tag Manager", (h, html) => html.includes("googletagmanager.com/gtm.js")],
  ["HubSpot", (h, html) => html.includes("hs-scripts.com") || html.includes("hubspot")],
  ["Intercom", (h, html) => html.includes("intercom")],
  ["Segment", (h, html) => html.includes("cdn.segment.com")],
  ["Sentry", (h, html) => html.includes("sentry")],
  ["Framer", (h, html) => html.includes("framerusercontent") || html.includes("framer.com")],
  ["Webflow", (h, html) => html.includes("webflow")],
  ["Wix", (h, html) => html.includes("wix.com") || html.includes("wixstatic")],
  ["Squarespace", (h, html) => html.includes("squarespace")],
  ["Ghost", (h, html) => html.includes("ghost.io") || /content=["']Ghost/.test(html)],
];
function detectTech(headers, html) {
  const h = [...headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n").toLowerCase();
  const lower = html.toLowerCase();
  return TECH_SIGNATURES.filter(([, fn]) => { try { return fn(h, lower); } catch { return false; } })
    .map(([name]) => name);
}
function socialLinks(html) {
  const out = {};
  const patterns = {
    twitter_x: /https?:\/\/(?:www\.)?(?:twitter\.com|x\.com)\/([A-Za-z0-9_]+)/i,
    linkedin: /https?:\/\/(?:www\.)?linkedin\.com\/(?:company|in)\/([A-Za-z0-9\-_%]+)/i,
    github: /https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9\-]+)/i,
    youtube: /https?:\/\/(?:www\.)?youtube\.com\/(?:@|channel\/|c\/)([A-Za-z0-9\-_]+)/i,
    instagram: /https?:\/\/(?:www\.)?instagram\.com\/([A-Za-z0-9_.]+)/i,
    facebook: /https?:\/\/(?:www\.)?facebook\.com\/([A-Za-z0-9_.]+)/i,
  };
  for (const [k, re] of Object.entries(patterns)) {
    const m = html.match(re);
    if (m && !/^(share|intent|sharer|home|login)$/i.test(m[1])) out[k] = m[0];
  }
  return out;
}
function publicEmails(html) {
  const found = new Set();
  for (const m of html.matchAll(/mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/gi)) found.add(m[1].toLowerCase());
  for (const m of html.matchAll(/\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:com|io|co|net|org|kr|ai|dev))\b/gi)) {
    const e = m[1].toLowerCase();
    if (!/\.(png|jpg|jpeg|gif|svg|webp)$/.test(e) && !e.includes("example.")) found.add(e);
  }
  return [...found].slice(0, 10);
}

// ---------- tool: domain-intel ----------
async function domainIntel(payload) {
  const domain = normalizeDomain(payload.domain || payload.url || "");
  const [a, aaaa, mxRaw, txt, dmarcTxt] = await Promise.all([
    dnsQuery(domain, "A"), dnsQuery(domain, "AAAA"), dnsQuery(domain, "MX"),
    dnsQuery(domain, "TXT"), dnsQuery(`_dmarc.${domain}`, "TXT"),
  ]);
  const mx = mxRaw.map((r) => r.replace(/^\d+\s+/, "").replace(/\.$/, ""));
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${domain} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${domain} resolves to ${ip.trim()}`);

  let httpStatus = null, finalUrl = null, chain = [], html = "", headers = new Headers();
  let sslValid = false, fetchError = null;
  try {
    const r = await fetchChain(`https://${domain}/`, {}, 10000);
    httpStatus = r.resp.status; finalUrl = r.finalUrl; chain = r.chain; headers = r.resp.headers;
    sslValid = true; // HTTPS handshake + response succeeded
    html = await readTextCapped(r.resp);
  } catch (e) {
    fetchError = e.message;
    try { // fall back to http to distinguish SSL failure from dead domain
      const r = await fetchChain(`http://${domain}/`, {}, 8000);
      httpStatus = r.resp.status; finalUrl = r.finalUrl; chain = r.chain; headers = r.resp.headers;
      html = await readTextCapped(r.resp);
    } catch { /* keep fetchError */ }
  }

  return {
    domain,
    final_url: finalUrl,
    http_status: httpStatus,
    redirect_chain: chain,
    dns: {
      a_records: a, aaaa_records: aaaa, mx_records: mx,
      email_provider: emailProvider(mx),
      has_spf: txt.some((t) => /v=spf1/i.test(t)),
      has_dmarc: dmarcTxt.some((t) => /v=DMARC1/i.test(t)),
      txt_records: txt.slice(0, 10),
    },
    ssl: {
      valid: sslValid,
      note: sslValid
        ? "HTTPS handshake succeeded. Certificate issuer/expiry are not checked; check CT logs for detail."
        : `HTTPS failed${fetchError ? `: ${fetchError}` : ""}`,
    },
    tech_stack: html ? detectTech(headers, html) : [],
    server_header: headers.get("server"),
    business_meta: {
      title: html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null,
      description: metaContent(html, "description") || metaContent(html, "og:description"),
      og_image: metaContent(html, "og:image"),
      og_site_name: metaContent(html, "og:site_name"),
      social_links: socialLinks(html),
      public_emails: publicEmails(html),
    },
    ...(fetchError && !finalUrl ? { fetch_error: fetchError } : {}),
  };
}

// ---------- tool: agent-readiness ----------
const AI_BOTS = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User",
  "PerplexityBot", "Google-Extended", "CCBot", "Applebot-Extended", "Bytespider", "meta-externalagent"];
function parseRobots(text) {
  // Returns {botName: "allowed"|"disallowed"|"unspecified"} for AI_BOTS.
  const groups = []; // {agents:[], rules:[{type,path}]}
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const m = line.match(/^([A-Za-z-]+)\s*:\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase(), value = m[2].trim();
    if (key === "user-agent") {
      if (!current || current.rules.length) { current = { agents: [], rules: [] }; groups.push(current); }
      current.agents.push(value.toLowerCase());
    } else if ((key === "allow" || key === "disallow") && current) {
      current.rules.push({ type: key, path: value });
    }
  }
  const policy = {};
  for (const bot of AI_BOTS) {
    const specific = groups.find((g) => g.agents.includes(bot.toLowerCase()));
    const star = groups.find((g) => g.agents.includes("*"));
    const group = specific || star;
    if (!group) { policy[bot] = "unspecified"; continue; }
    const rootDisallow = group.rules.some((r) => r.type === "disallow" && (r.path === "/" || r.path === "/*"));
    const rootAllow = group.rules.some((r) => r.type === "allow" && r.path === "/");
    if (specific) policy[bot] = rootDisallow && !rootAllow ? "disallowed" : "allowed";
    else policy[bot] = rootDisallow && !rootAllow ? "disallowed" : "unspecified";
  }
  return policy;
}
async function headOrGet(url) {
  try {
    const r = await fetchChain(url, {}, 8000);
    return r.resp;
  } catch { return null; }
}
async function agentReadiness(payload) {
  const base = normalizeUrl(payload.url || payload.domain || "");
  const origin = base.origin;
  const fixes = [];
  let score = 0;

  // robots.txt (25 pts)
  let robotsPolicy = Object.fromEntries(AI_BOTS.map((b) => [b, "unspecified"]));
  let robotsExists = false;
  const robotsResp = await headOrGet(`${origin}/robots.txt`);
  if (robotsResp && robotsResp.ok) {
    robotsExists = true;
    robotsPolicy = parseRobots(await readTextCapped(robotsResp, 200000));
    score += 10;
    const allowed = AI_BOTS.filter((b) => robotsPolicy[b] === "allowed").length;
    const disallowed = AI_BOTS.filter((b) => robotsPolicy[b] === "disallowed").length;
    score += Math.round(15 * (allowed + (AI_BOTS.length - allowed - disallowed) * 0.5) / AI_BOTS.length);
    if (disallowed) fixes.push(`${disallowed} AI crawler(s) are disallowed in robots.txt; allow GPTBot/ClaudeBot/PerplexityBot if you want AI search visibility.`);
  } else fixes.push("No robots.txt found; add one with explicit AI crawler rules.");

  // llms.txt (25 pts)
  let llms = { exists: false, url: `${origin}/llms.txt`, bytes: 0, estimated_tokens: 0, has_markdown_links: false };
  const llmsResp = await headOrGet(`${origin}/llms.txt`);
  if (llmsResp && llmsResp.ok) {
    const text = await readTextCapped(llmsResp, 200000);
    if (text.trim().length > 20 && !/<html/i.test(text.slice(0, 500))) {
      llms = { exists: true, url: `${origin}/llms.txt`, bytes: text.length,
        estimated_tokens: Math.ceil(text.length / 4), has_markdown_links: /\[[^\]]+\]\([^)]+\)/.test(text) };
      score += llms.has_markdown_links ? 25 : 18;
      if (!llms.has_markdown_links) fixes.push("llms.txt exists but has no markdown links; link your key pages.");
    } else fixes.push("llms.txt URL returns HTML, not a text file; serve a real llms.txt.");
  } else fixes.push("No llms.txt; add one summarizing your site for LLM agents (llmstxt.org).");

  // well-known + sitemap (20 pts)
  const wk = {};
  for (const [key, path, pts] of [
    ["agent_card_json", "/.well-known/agent-card.json", 8],
    ["x402", "/.well-known/x402", 4],
    ["sitemap_xml", "/sitemap.xml", 8],
  ]) {
    const r = await headOrGet(origin + path);
    wk[key] = !!(r && r.ok);
    if (wk[key]) score += pts;
  }
  if (!wk.agent_card_json) fixes.push("No /.well-known/agent-card.json; publish one so agents can discover your capabilities.");
  if (!wk.sitemap_xml) fixes.push("No /sitemap.xml; add one for crawler discovery.");

  // homepage structured data + meta (30 pts)
  let jsonLdCount = 0; const schemaTypes = new Set();
  let hasTitle = false, hasDescription = false, hasOg = false;
  try {
    const r = await fetchChain(base.toString(), {}, 10000);
    const html = await readTextCapped(r.resp);
    for (const m of html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
      jsonLdCount++;
      try {
        const parsed = JSON.parse(m[1]);
        const items = Array.isArray(parsed) ? parsed : [parsed, ...(parsed["@graph"] || [])];
        for (const it of items) if (it && it["@type"]) schemaTypes.add(String(it["@type"]));
      } catch { /* invalid JSON-LD still counts as attempt */ }
    }
    hasTitle = /<title[^>]*>[^<]{3,}<\/title>/i.test(html);
    hasDescription = !!metaContent(html, "description");
    hasOg = !!metaContent(html, "og:title");
  } catch { fixes.push("Homepage could not be fetched; check availability."); }
  if (jsonLdCount) score += 15; else fixes.push("No JSON-LD structured data; add schema.org markup (Organization, WebSite, FAQ).");
  if (hasTitle) score += 5;
  if (hasDescription) score += 5; else fixes.push("No meta description; agents use it as your summary.");
  if (hasOg) score += 5; else fixes.push("No Open Graph tags; add og:title/og:description/og:image.");

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
  return {
    url: base.toString(), origin, score, grade,
    robots_txt: { exists: robotsExists, ai_policy: robotsPolicy },
    llms_txt: llms,
    well_known: wk,
    structured_data: { json_ld_count: jsonLdCount, schema_types: [...schemaTypes] },
    meta: { has_title: hasTitle, has_description: hasDescription, has_open_graph: hasOg },
    actionable_fixes: fixes,
  };
}

// ---------- tool: verify-citations ----------
function tokens(text) {
  return text.toLowerCase().replace(/[^a-z0-9가-힣\s]/g, " ").split(/\s+/).filter((t) => t.length > 1);
}
async function verifyOne(item) {
  const claim = String(item.claim_or_quote ?? item.claim ?? "").trim();
  let url;
  try { url = normalizeUrl(item.url).toString(); }
  catch (e) {
    if (/^blocked private/.test(e.message)) throw e;
    return { url: item.url, final_url: null, http_status: null, status: "dead_url", match_score: 0, matched_snippet: null, page_title: null, error: "invalid url" };
  }
  let resp, finalUrl;
  try {
    const r = await fetchChain(url, {}, 10000);
    resp = r.resp; finalUrl = r.finalUrl;
  } catch (e) {
    if (/^blocked private/.test(e.message)) throw e;
    return { url, final_url: null, http_status: null, status: "dead_url", match_score: 0, matched_snippet: null, page_title: null, error: e.message };
  }
  const html = await readTextCapped(resp);
  const title = html.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim() || null;
  if (resp.status >= 400)
    return { url, final_url: finalUrl, http_status: resp.status, status: "dead_url", match_score: 0, matched_snippet: null, page_title: title };
  const pageText = stripHtml(html);
  const pageLower = pageText.toLowerCase();
  const claimLower = claim.toLowerCase().replace(/\s+/g, " ");
  let matchScore = 0, snippet = null;
  if (claimLower && pageLower.includes(claimLower)) {
    matchScore = 1;
    const idx = pageLower.indexOf(claimLower);
    snippet = pageText.slice(Math.max(0, idx - 80), idx + claim.length + 80);
  } else {
    const claimTokens = [...new Set(tokens(claim))];
    if (claimTokens.length) {
      const pageTokenSet = new Set(tokens(pageText));
      const hit = claimTokens.filter((t) => pageTokenSet.has(t));
      matchScore = Math.round((hit.length / claimTokens.length) * 1000) / 1000;
      if (hit.length) {
        const idx = pageLower.indexOf(hit[0]);
        if (idx >= 0) snippet = pageText.slice(Math.max(0, idx - 80), idx + 200);
      }
    }
  }
  const status = matchScore >= 0.85 ? "verified" : matchScore >= 0.45 ? "partial" : "not_found";
  return { url, final_url: finalUrl, http_status: resp.status, status, match_score: matchScore, matched_snippet: snippet, page_title: title };
}
async function verifyCitations(payload) {
  const items = Array.isArray(payload.items) ? payload.items.slice(0, 10) : [];
  if (!items.length) throw new Error("items array required (1-10 entries of {url, claim_or_quote})");
  const results = await Promise.all(items.map(verifyOne));
  const summary = { total: results.length, verified: 0, partial: 0, not_found: 0, dead_url: 0 };
  for (const r of results) summary[r.status]++;
  return { summary, results };
}

// Validate targets before the payment gate so blocked/invalid requests
// are rejected with 400 and never charged.
function validateToolInput(name, args) {
  const payload = args || {};
  if (name === "inspect_domain_intel") normalizeDomain(payload.domain || payload.url || "");
  else if (name === "audit_agent_readiness") normalizeUrl(payload.url || payload.domain || "");
  else if (name === "verify_citations") {
    const items = Array.isArray(payload.items) ? payload.items.slice(0, 10) : [];
    if (!items.length) throw new Error("items array required (1-10 entries of {url, claim_or_quote})");
    for (const item of items) {
      try { normalizeUrl(item?.url); }
      catch (e) { if (/^blocked private/.test(e.message)) throw e; /* other invalid URLs stay per-item dead_url */ }
    }
  }
}
const PATH_TO_TOOL = {
  "/v1/domain-intel": "inspect_domain_intel",
  "/v1/agent-readiness": "audit_agent_readiness",
  "/v1/verify-citations": "verify_citations",
};


export { domainIntel, agentReadiness, verifyCitations, validateToolInput, normalizeDomain, normalizeUrl };
