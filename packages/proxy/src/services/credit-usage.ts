import { allocateRequestLogId } from './accounting/types';
import { readCreditBatch, BILLING_CURRENCY_KEY, getSystemConfigValue, normalizeBillingCurrencyCode, type GatewayRepositories } from '@octafuse/core';
import type { Context } from 'hono';
import type { Env } from '../app';

// Scope the ID to this request only. Streaming accounting may run long after
// the route has returned and the underlying repositories are shared.
export function scopeCreditUsage(repositories: GatewayRepositories, id: string, holdId: string,
	committed: () => Promise<void>): GatewayRepositories {
	return Object.create(repositories, { creditDelivery: { value: { id, holdId, committed } } });
}

export function creditLogId(repositories: GatewayRepositories): string {
	return repositories.creditDelivery?.id ?? allocateRequestLogId();
}

async function authorized(secret?: string, supplied?: string) {
	if (!secret || secret.length < 32 || !supplied) return false;
	const hash = async (s: string) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
	const [a, b] = await Promise.all([hash(secret), hash(supplied)]);
	let mismatch = 0;
	for (let i = 0; i < a.length; i++) mismatch |= a[i] ^ b[i];
	return mismatch === 0;
}

// Never expose raw request logs, upstream bodies, user identities or keys.
export async function readCreditUsage(c: Context<Env>) {
	if (!await authorized(c.env.AI_CREDIT_GATEWAY_SECRET, c.req.header('X-AI-Credit-Key'))) {
		return c.json({ error: 'Forbidden' }, 403);
	}
	const items: unknown = await c.req.json().catch(() => null);
	if (!Array.isArray(items) || items.length > 50 || items.some(x =>
		typeof x?.id !== 'string' || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x.id) ||
		typeof x.userId !== 'string' || !x.userId)) return c.json({ error: 'Invalid request' }, 400);
	const repos = c.get('repositories');
	const { pending, logged } = await readCreditBatch(repos.client, items.map(x => x.id));
	const currency = logged.size ? normalizeBillingCurrencyCode(await getSystemConfigValue(repos, BILLING_CURRENCY_KEY)) : null;
	const results = [];
	for (const { id, userId } of items) {
		const snapshot = pending.get(id);
		if (snapshot != null) {
			// An invalid or mismatched record is not evidence for a refund.
			const event = JSON.parse(snapshot);
			if (event.userId === userId && event.usage?.id === id) {
				const { status, currency, model, cost, input, output, cacheRead, cacheWrite } = event.usage;
				results.push({ id, currency, status, model, cost, input, output, cacheRead, cacheWrite });
			}
			continue;
		}
		const log = logged.get(id);
		if (!log) {
			results.push({ id, status: 'missing' });
			continue;
		}
		if (log.id !== id || log.user_id !== userId || log.charged_cost == null ||
			!Number.isFinite(Number(log.charged_cost)) || Number(log.charged_cost) < 0) continue;
		results.push({
			id, currency, status: log.status, model: log.model_id,
			cost: log.status === 'error' ? 0 : Number(log.charged_cost),
			input: log.input_tokens, output: log.output_tokens,
			cacheRead: log.cache_read_tokens, cacheWrite: log.cache_write_tokens,
		});
	}
	c.header('Cache-Control', 'no-store');
	return c.json(results);
}
