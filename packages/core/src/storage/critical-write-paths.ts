import { BILLING_CURRENCY_KEY, normalizeBillingCurrencyCode } from '../lib/billing-currency';
import { roundGatewayMoney } from '../lib/money-precision';
import type { D1Database } from '@cloudflare/workers-types';
import type { CreateUserWithKeyParams } from '../db/user-with-key-types';
import type { InsertUserBudgetAuditLogParams } from '../db/user-budget-audit-params';
import type { InsertKeyParams } from '../db/api-keys-types';
import type { InsertRequestLogParams } from '../db/request-logs-types';
import type { GrantWalletCreditParams, GrantWalletCreditResult } from '../db/wallet-credit';
import {
	createApiKeyWithAuditD1,
	createUserWithKeyD1,
	getSystemConfigValueD1,
	getUserBudgetSnapshotD1,
	grantWalletCreditWithAuditTxD1,
	insertRequestUsageAndChargeTxD1,
	updateUserBudgetWithAuditTxD1,
	applyUserBudgetTransitionWithAuditD1,
} from '../db/d1/critical-writes.impl';
import {
	createApiKeyWithAuditMy,
	createUserWithKeyMy,
	getSystemConfigValueMy,
	getUserBudgetSnapshotMy,
	grantWalletCreditWithAuditTxMy,
	insertRequestUsageAndChargeTxMy,
	updateUserBudgetWithAuditTxMy,
	applyUserBudgetTransitionWithAuditMy,
} from '../db/mysql/critical-writes.impl';
import {
	createApiKeyWithAuditPg,
	createUserWithKeyPg,
	getSystemConfigValuePg,
	getUserBudgetSnapshotPg,
	grantWalletCreditWithAuditTxPg,
	insertRequestUsageAndChargeTxPg,
	updateUserBudgetWithAuditTxPg,
	applyUserBudgetTransitionWithAuditPg,
} from '../db/postgres/critical-writes.impl';
import type { GatewayDatabaseClient } from './database-client';
import { createD1DatabaseClient } from './database-client';
import type { InsertUserAuditLogParams } from '../db/user-audit-logs-types';
import type { GatewayRepositories } from './repositories';

export type UserBudgetSnapshot = {
	budgetSpent: number;
	budgetMax: number | null;
	budgetPeriod: string | null;
	budgetResetAt: string | null;
	walletGranted: number;
	walletSpent: number;
};

export type StorageRef = D1Database | GatewayDatabaseClient | GatewayRepositories;

export function resolveDatabaseClient(storage: StorageRef): GatewayDatabaseClient {
	if ('driver' in storage) {
		return storage;
	}
	if ('client' in storage) {
		return (storage as GatewayRepositories).client;
	}
	return createD1DatabaseClient(storage as D1Database);
}

export async function getUserBudgetSnapshot(
	storage: StorageRef,
	userId: string
): Promise<UserBudgetSnapshot | null> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		return getUserBudgetSnapshotD1(client, userId);
	}
	if (client.driver === 'mysql') {
		return getUserBudgetSnapshotMy(client, userId);
	}
	return getUserBudgetSnapshotPg(client, userId);
}

export async function getSystemConfigValue(storage: StorageRef, key: string): Promise<string | null> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		return getSystemConfigValueD1(client, key);
	}
	if (client.driver === 'mysql') {
		return getSystemConfigValueMy(client, key);
	}
	return getSystemConfigValuePg(client, key);
}

/** Insert a user, its billing key and audit records in one transaction. */
export async function createUserWithKey(storage: StorageRef, params: CreateUserWithKeyParams): Promise<void> {
	if (params.key.userId !== params.user.id || params.audits.some((audit) => audit.userId !== params.user.id)) {
		throw new Error('Provisioning identity mismatch');
	}
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') return createUserWithKeyD1(client, params);
	if (client.driver === 'mysql') return createUserWithKeyMy(client, params);
	return createUserWithKeyPg(client, params);
}

export async function createApiKeyWithAudit(
	storage: StorageRef,
	params: {
		insert: InsertKeyParams;
		audit: InsertUserBudgetAuditLogParams;
	}
): Promise<void> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		await createApiKeyWithAuditD1(client, params);
		return;
	}
	if (client.driver === 'mysql') {
		await createApiKeyWithAuditMy(client, params);
		return;
	}
	await createApiKeyWithAuditPg(client, params);
}

/**
 * 条件更新 `users` 预算字段并写 `user_audit_logs`。
 * Postgres / MySQL：`WHERE id=? AND budget_reset_at` 与读库时的 `expectedBudgetResetAt` 一致才更新；否则跳过审计（并发 lazy reset 已由另一请求提交）。
 */
export async function updateUserBudgetWithAuditTx(
	storage: StorageRef,
	params: {
		userId: string;
		expectedBudgetResetAt: string | null;
		budgetSpent: number;
		budgetResetAt: string | null;
		budgetMax?: number | null;
		/** 触发本次写回的密钥（若有），写入审计 `api_key_id` */
		apiKeyId: string | null;
		audit: Omit<InsertUserBudgetAuditLogParams, 'id' | 'apiKeyId' | 'afterSpent' | 'afterBudgetResetAt'>;
	}
): Promise<void> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		await updateUserBudgetWithAuditTxD1(client, params);
		return;
	}
	if (client.driver === 'mysql') {
		await updateUserBudgetWithAuditTxMy(client, params);
		return;
	}
	await updateUserBudgetWithAuditTxPg(client, params);
}

export async function insertRequestUsageAndChargeTx(
	storage: StorageRef,
	params: {
		requestLog: InsertRequestLogParams;
		shouldChargeBudget: boolean;
		/** `users.id`，与 `requestLog.userId` 一致 */
		userId: string;
		beforeSpent: number;
		chargedCost: number;
		/** 本次从永久池扣掉的部分；缺省 0（整笔走周期） */
		chargedFromWallet?: number;
		audit: Omit<InsertUserBudgetAuditLogParams, 'id' | 'afterSpent' | 'deltaSpent'>;
	}
): Promise<void> {
	const client = resolveDatabaseClient(storage);
	const delivery = 'creditDelivery' in storage ? storage.creditDelivery : undefined;
	let payload: string | undefined;
	if (delivery) {
		const log = params.requestLog;
		if (delivery.id !== log.id || log.userId !== params.userId || !Number.isFinite(log.chargedCost) || log.chargedCost < 0)
			throw new Error('Invalid credit accounting event');
		const currency = normalizeBillingCurrencyCode(await getSystemConfigValue(client, BILLING_CURRENCY_KEY));
		payload = JSON.stringify({
			holdId: delivery.holdId, userId: params.userId,
			usage: {
				id: log.id, status: log.status, currency, model: log.modelId,
				cost: log.status === 'error' ? 0 : roundGatewayMoney(log.chargedCost),
				input: log.inputTokens, output: log.outputTokens,
				cacheRead: log.cacheReadTokens, cacheWrite: log.cacheWriteTokens,
			},
		});
	}
	if (client.driver === 'd1') await insertRequestUsageAndChargeTxD1(client, params, payload);
	else if (client.driver === 'mysql') await insertRequestUsageAndChargeTxMy(client, params, payload);
	else await insertRequestUsageAndChargeTxPg(client, params, payload);
	// An unsuccessful wake must never replay a committed budget transaction.
	if (delivery) {
		try { await delivery.committed(); }
		catch { console.warn('[Credits] committed delivery deferred'); }
	}
}

/** 原子写入预算转换结果并插入审计（Admin budget transition）。 */
export async function applyUserBudgetTransitionWithAuditTx(
	storage: StorageRef,
	params: {
		userId: string;
		budgetMax: number | null;
		budgetBase: number;
		budgetSpent: number;
		budgetPeriod: string;
		budgetResetAt: string | null;
		metadata?: string | null;
		audit: InsertUserAuditLogParams;
	}
): Promise<boolean> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		return applyUserBudgetTransitionWithAuditD1(client, params);
	}
	if (client.driver === 'mysql') {
		return applyUserBudgetTransitionWithAuditMy(client, params);
	}
	return applyUserBudgetTransitionWithAuditPg(client, params);
}

/**
 * 永久额度增量加额：`wallet_granted += amount` + 一条 `wallet_credit` 审计。
 * 靠 `user_audit_logs.dedup_key = external_ref` 幂等；重放返回 `duplicate`。
 */
export async function grantWalletCreditWithAuditTx(
	storage: StorageRef,
	params: GrantWalletCreditParams
): Promise<GrantWalletCreditResult> {
	const client = resolveDatabaseClient(storage);
	if (client.driver === 'd1') {
		return grantWalletCreditWithAuditTxD1(client, params);
	}
	if (client.driver === 'mysql') {
		return grantWalletCreditWithAuditTxMy(client, params);
	}
	return grantWalletCreditWithAuditTxPg(client, params);
}
