import { sqlitePlaceholdersToPg } from '../db/shared/sql-placeholders';
import type { RequestLogRow } from '../types';
import type { GatewayDatabaseClient } from './database-client';

export type PendingCredit = { request_id: string; payload: string; attempts: number };
const batch = 12;

// The lease is both a crash timeout and a fencing token. No transaction is
// held during HTTP. A stale worker cannot acknowledge a reclaimed row.
export async function claimCredits(db: GatewayDatabaseClient, lease: string, now: number): Promise<PendingCredit[]> {
	const until = now + 60_000;
	if (db.driver === 'postgres') {
		return await db.raw<PendingCredit[]>`
			UPDATE credit_settlement_outbox SET lease = ${lease}, due_ms = ${until}, attempts = attempts + 1
			WHERE request_id IN (SELECT request_id FROM credit_settlement_outbox WHERE due_ms <= ${now}
				ORDER BY due_ms, request_id LIMIT ${batch} FOR UPDATE SKIP LOCKED)
			RETURNING request_id, payload, attempts`;
	}
	if (db.driver === 'mysql') {
		await db.raw.query(`UPDATE credit_settlement_outbox SET lease = ?, due_ms = ?, attempts = attempts + 1
			WHERE due_ms <= ? ORDER BY due_ms, request_id LIMIT ?`, [lease, until, now, batch]);
		const [rows] = await db.raw.execute('SELECT request_id, payload, attempts FROM credit_settlement_outbox WHERE lease = ?', [lease]);
		return rows as PendingCredit[];
	}
	const { results } = await db.raw.prepare(`UPDATE credit_settlement_outbox
		SET lease = ?, due_ms = ?, attempts = attempts + 1 WHERE request_id IN
		(SELECT request_id FROM credit_settlement_outbox WHERE due_ms <= ? ORDER BY due_ms, request_id LIMIT ?)
		RETURNING request_id, payload, attempts`).bind(lease, until, now, batch).all<PendingCredit>();
	return results;
}

export async function finishCredit(db: GatewayDatabaseClient, lease: string, id: string, retryAt?: number) {
	if (db.driver === 'postgres') {
		if (retryAt == null) await db.raw`DELETE FROM credit_settlement_outbox WHERE request_id = ${id} AND lease = ${lease}`;
		else await db.raw`UPDATE credit_settlement_outbox SET due_ms = ${retryAt}, lease = NULL
			WHERE request_id = ${id} AND lease = ${lease}`;
		return;
	}
	const statement = retryAt == null
		? 'DELETE FROM credit_settlement_outbox WHERE request_id = ? AND lease = ?'
		: 'UPDATE credit_settlement_outbox SET due_ms = ?, lease = NULL WHERE request_id = ? AND lease = ?';
	const args = retryAt == null ? [id, lease] : [retryAt, id, lease];
	if (db.driver === 'mysql') await db.raw.execute(statement, args);
	else await db.raw.prepare(statement).bind(...args).run();
}

type UsageRow = Pick<RequestLogRow, 'id' | 'user_id' | 'status' | 'charged_cost' | 'model_id'
	| 'input_tokens' | 'output_tokens' | 'cache_read_tokens' | 'cache_write_tokens'>;

// Reconciliation must not fetch request bodies or run a paginated log query
// per hold. Prefer the transactional snapshot, including the original currency,
// even if the corresponding request log has already expired.
export async function readCreditBatch(db: GatewayDatabaseClient, ids: string[]) {
	if (ids.length > 50) throw new RangeError('Too many billing references');
	const pending = new Map<string, string>();
	const logged = new Map<string, UsageRow>();
	async function select<T>(projection: string, keys: string[]): Promise<T[]> {
		if (!keys.length) return [];
		const query = projection + ' IN (' + keys.map(() => '?').join(',') + ')';
		if (db.driver === 'postgres') return await db.raw.unsafe(sqlitePlaceholdersToPg(query), keys) as unknown as T[];
		if (db.driver === 'mysql') return (await db.raw.execute(query, keys))[0] as T[];
		return (await db.raw.prepare(query).bind(...keys).all<T>()).results;
	}
	for (const row of await select<{ request_id: string; payload: string }>(
		'SELECT request_id, payload FROM credit_settlement_outbox WHERE request_id', ids)) {
		pending.set(row.request_id, row.payload);
	}
	for (const row of await select<UsageRow>(
		`SELECT id, user_id, status, charged_cost, model_id, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
		FROM api_key_request_logs WHERE id`, ids.filter(id => !pending.has(id)))) {
		logged.set(row.id, row);
	}
	return { pending, logged };
}
