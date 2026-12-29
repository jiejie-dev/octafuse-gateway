import { claimCredits, finishCredit, type GatewayDatabaseClient } from '@octafuse/core';
import type { Env } from '../app';
import { creditOrigin } from './ai-credits';

type BillingEnv = Pick<Env['Bindings'], 'AI_CREDIT_API_ORIGIN' | 'AI_CREDIT_GATEWAY_SECRET'>;
const active = new WeakMap<GatewayDatabaseClient, { again: boolean; work: Promise<void> }>();

export function wakeCredits(db: GatewayDatabaseClient, env: BillingEnv): Promise<void> {
	const previous = active.get(db);
	if (previous) {
		previous.again = true;
		return previous.work;
	}
	const state = { again: false, work: Promise.resolve() };
	active.set(db, state);
	state.work = (async () => {
		try {
			do {
				state.again = false;
				await drainCredits(db, env);
			} while (state.again);
		} catch {
			console.warn('[Credits] delivery deferred until recovery');
		} finally {
			active.delete(db);
		}
	})();
	return state.work;
}

export async function drainCredits(db: GatewayDatabaseClient, env: BillingEnv) {
	const origin = creditOrigin(env);
	const secret = env.AI_CREDIT_GATEWAY_SECRET;
	if (!origin || !secret || secret.length < 32) return;
	for (let i = 0; i < 16; i++) {
		const lease = crypto.randomUUID();
		const rows = await claimCredits(db, lease, Date.now());
		if (!rows.length) break;
		await Promise.all(rows.map(async (row) => {
			let accepted = false;
			try {
				const response = await fetch(origin + '/internal/ai-credits/settle', {
					method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
					headers: { 'Content-Type': 'application/json', 'X-AI-Credit-Key': secret },
					body: row.payload,
				});
				accepted = response.ok && (await response.json() as { id?: string }).id === row.request_id;
			} catch { /* A lost acknowledgement is safe to retry with the same ID. */ }
			const backoff = Math.min(3_600_000, 1000 * 2 ** Math.min(12, row.attempts - 1));
			if (!accepted && (row.attempts === 1 || row.attempts % 10 === 0))
				console.warn('[Credits] retry pending', row.request_id, row.attempts);
			await finishCredit(db, lease, row.request_id, accepted ? undefined : Date.now() + backoff + Math.floor(Math.random() * 1000));
		}));
	}
}
