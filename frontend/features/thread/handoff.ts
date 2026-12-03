import type { CaseSummary } from '@/shared/api/client';

type Pending = { session: CaseSummary; ready: Promise<unknown>; text: string; evidence: string; files: File[] };

let pending: Pending | null = null;

export function handOff(next: Pending) {
	pending = next;
}

export const peekHandoff = (caseId: string) => (pending?.session.id === caseId ? pending : null);

export function takeHandoff(caseId: string) {
	if (pending?.session.id !== caseId) return null;
	const taken = pending;
	pending = null;
	return taken;
}
