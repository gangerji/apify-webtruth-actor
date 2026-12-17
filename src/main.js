import { Actor } from 'apify';
import { domainIntel, agentReadiness, verifyCitations, verifyAcademic, validateToolInput } from './core.js';

// Pay-per-event: charge ONLY after a successful result has been stored.
// Input errors, blocked hosts, and any thrown failure (4xx/5xx equivalent)
// exit before this point, so Actor.charge() is never called for them.
// Event names must match the pricing events defined in Apify Console
// (Publication > Monetization > Pay per event).
const CHARGE_EVENTS = {
    'domain-intel': 'domain-intel',
    'agent-readiness': 'agent-readiness',
    'verify-citations': 'verify-citations',
    'verify-academic': 'verify-academic',
};

async function chargeOnSuccess(mode) {
    const eventName = CHARGE_EVENTS[mode];
    if (!eventName) return;
    const pricing = Actor.getChargingManager?.().getPricingInfo?.();
    if (pricing && !pricing.isPayPerEvent) {
        console.log(`Skipping charge for ${eventName}: pay-per-event pricing is not active.`);
        return;
    }
    const { eventChargeLimitReached } = await Actor.charge({ eventName, count: 1 });
    if (eventChargeLimitReached) {
        console.log(`Charge limit reached for ${eventName}.`);
    }
}

await Actor.init();

try {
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
    } else if (mode === 'verify-academic') {
        // Single: {doi} | {arxiv_id} | {citation} | {title, authors, year}.
        // Batch: {items: [...]} (max 5; extra entries are ignored, matching the Worker).
        // Note: `items` here holds academic entries, unlike verify-citations
        // where `citations` (or `items`) holds {url, claim_or_quote} entries.
        const payload = {
            doi: input.doi, arxiv_id: input.arxiv_id, citation: input.citation,
            title: input.title, authors: input.authors, year: input.year,
            items: input.items,
        };
        // Throws on empty/invalid input before any charge can happen.
        validateToolInput('verify_academic', payload);
        result = await verifyAcademic(payload);
    } else {
        throw new Error(`unknown mode: ${mode} (expected domain-intel, agent-readiness, verify-citations, or verify-academic)`);
    }

    // Store the result first, then charge: a crash before this point
    // must never bill the user.
    await Actor.pushData({ mode, ...result });
    await Actor.setValue('OUTPUT', { mode, ...result });
    await chargeOnSuccess(mode);
    console.log(`WebTruth ${mode} done.`);
} catch (error) {
    // No charge on failure: rethrow so the run is marked failed.
    console.error(`WebTruth run failed (not charged): ${error.message}`);
    throw error;
}

await Actor.exit();
