import { createD1DatabaseClient } from '@octafuse/core';
import { workerApp } from './runtime/workers';
import type { Env } from './app';
import { wakeCredits } from './services/credit-delivery';

export type { Env } from './app';

export default {
	fetch: workerApp.fetch,
	async scheduled(_event: unknown, env: Env['Bindings']) {
		if (env.DB) await wakeCredits(createD1DatabaseClient(env.DB), env);
	},
};
