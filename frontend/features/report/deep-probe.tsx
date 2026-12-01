'use client';

import { useEffect } from 'react';
import { assess, explore, type Assessment } from '@/shared/api/client';

const running = new Set<string>();

export function useDeepProbe(caseId: string, a: Assessment, onAssess: (a: Assessment) => void) {
	const checks = a.checks ?? [];
	const done = checks.some((c) => c.check === 'deep_probe');
	const seedable = checks.some((c) => c.kind === 'domain' || c.kind === 'link');
	useEffect(() => {
		if (done || !seedable || running.has(caseId)) return;
		running.add(caseId);
		explore(caseId)
			.then(() => assess(caseId))
			.then(onAssess)
			.catch(() => {})
			.finally(() => running.delete(caseId));
	}, [caseId, done, seedable]);
}
