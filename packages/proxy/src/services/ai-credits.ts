import { GatewayErrorCode } from './gateway-error-codes';
import type { Env } from '../app';

export function creditOrigin(env: Pick<Env['Bindings'], 'AI_CREDIT_API_ORIGIN'>): string | null {
	try {
		const origin = new URL(env.AI_CREDIT_API_ORIGIN ?? '');
		if (origin.protocol !== 'https:' || origin.username || origin.password ||
			origin.pathname !== '/' || origin.search || origin.hash) return null;
		return origin.origin;
	} catch { return null; }
}

// The billing API determines the wallet and price from server policy. Never
// forward arbitrary client headers, paths, or redirects with these credentials.
export async function adjustCredits(
	env: Env['Bindings'], token: string, referenceId: string, operation: 'spend' | 'refund', userId?: string,
): Promise<{ balance: number; holdId: string } | 'insufficient' | 'unknown' | null> {
	const secret = env.AI_CREDIT_GATEWAY_SECRET;
	const origin = creditOrigin(env);
	if (!origin || !secret || secret.length < 32) return null;
	try {
		const response = await fetch(`${origin}/api/app/credit/${operation}`, {
			method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
			headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'X-AI-Credit-Key': secret,
				...(userId ? { 'X-AI-Credit-User': userId } : {}) },
			body: JSON.stringify({
				appId: '00000000-0000-0000-0000-000000000000', amount: 1, referenceId, description: 'AI gateway',
			}),
		});
		const body = await response.json() as { balance?: number; ledgerEntry?: { type?: string; id?: string }; error?: { code?: string } };
		if (!response.ok) return body.error?.code === GatewayErrorCode.insufficientCredits ? 'insufficient' : response.status >= 500 ? 'unknown' : null;
		if (operation === 'spend' && body.ledgerEntry?.type !== 'AiHold') return 'unknown';
		const holdId = body.ledgerEntry?.id;
		if (!holdId || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(holdId)) return 'unknown';
		return typeof body.balance === 'number' && Number.isSafeInteger(body.balance) && (operation === 'refund' || body.balance >= 0)
			? { balance: body.balance, holdId } : 'unknown';
	} catch {
		return 'unknown';
	}
}

// A lost debit acknowledgement can hide a committed debit. Compensate with
// the same reference. Never replay the generation or use a new reference.
export async function refundCredits(env: Env['Bindings'], token: string, requestId: string) {
	const result = await adjustCredits(env, token, requestId, 'refund');
	if (result == null || typeof result === 'string') console.error('[Credits] refund pending', requestId);
}
