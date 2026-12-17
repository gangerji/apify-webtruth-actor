import { Actor } from 'apify';
import { domainIntel, agentReadiness, verifyCitations } from './core.js';

await Actor.init();

const input = (await Actor.getInput()) ?? {};
const mode = input.mode ?? 'domain-intel';

let result;
if (mode === 'domain-intel') {
    if (!input.domain && !input.url) throw new Error('domain is required for domain-intel mode');
    result = await domainIntel({ domain: input.domain, url: input.url });
} else if (mode === 'agent-readiness') {
    if (!input.url && !input.domain) throw new Error('url is required for agent-readiness mode');
    result = await agentReadiness({ url: input.url, domain: input.domain });
} else if (mode === 'verify-citations') {
    const items = input.citations ?? input.items;
    if (!Array.isArray(items) || !items.length) {
        throw new Error('citations array is required for verify-citations mode (1-10 entries of {url, claim_or_quote})');
    }
    result = await verifyCitations({ items });
} else {
    throw new Error(`unknown mode: ${mode} (expected domain-intel, agent-readiness, or verify-citations)`);
}

await Actor.pushData({ mode, ...result });
await Actor.setValue('OUTPUT', { mode, ...result });
console.log(`WebTruth ${mode} done.`);

await Actor.exit();
