type Pending = { caseId: string; text: string; evidence: string; files: File[]; seeded?: boolean };

let pending: Pending | null = null;

export function handOff(next: Pending) {
	pending = next;
}

export const peekHandoff = (caseId: string) => (pending?.caseId === caseId ? pending : null);

export function takeHandoff(caseId: string) {
	if (pending?.caseId !== caseId) return null;
	const taken = pending;
	pending = null;
	return taken;
}
