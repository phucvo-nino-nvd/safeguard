// Accent/case-insensitive marking of the quotes each reason points at. One folded char per
// original char, so regex indices on the folded text map straight back to the original.
// Pure (no React, no aliases) so node --test can run it directly.

import type { Assessment, Check, Severity } from '../../shared/api/client.ts';

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const TAG = /^\[(left|right|center)\] ?(.*)$/;

export type Mark = { quote: string; rank: number; sev: Severity | 'hit' };
type Segment = { text: string; mark: Mark | null };
type LocatedReason = Pick<Assessment['reasons'][number], 'severity'> & {
	where: { evidence_id: string; quote: string | null }[];
};

const fold1 = (c: string) => {
	if (c === 'đ' || c === 'Đ') return 'd';
	const b = c.normalize('NFD')[0].toLowerCase();
	return b.length === 1 ? b : c;
};
const reEsc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function marksByEvidence(reasons: LocatedReason[], checks: Check[] = []): Record<string, Mark[]> {
	const byId: Record<string, Mark[]> = {};
	function add(id: string, quote: string, sev: Mark['sev']) {
		const marks = byId[id] ??= [];
		const rank = sev === 'hit' ? -1 : RANK[sev];
		const existing = marks.find((m) => m.quote === quote);
		if (!existing) marks.push({ quote, sev, rank });
		else if (rank > existing.rank) Object.assign(existing, { sev, rank });
	}
	for (const reason of reasons) {
		for (const loc of reason.where) add(loc.evidence_id, loc.quote ?? '', reason.severity);
	}
	for (const check of checks) {
		if (check.status === 'hit') {
			for (const id of check.evidence_ids ?? []) add(id, check.target, 'hit');
		}
	}
	return byId;
}

export function segments(text: string, marks: Mark[]): Segment[] {
	const chars = Array.from(text);
	const folded = chars.map(fold1).join('');
	const best: (Mark | null)[] = new Array(chars.length).fill(null);
	for (const mk of marks)
		for (const part of mk.quote.split(/\n|\[(?:left|right|center)\]/)) {
			const words = Array.from(part).map(fold1).join('').split(/\s+/).filter(Boolean);
			if (!words.length) continue;
			for (const m of folded.matchAll(new RegExp(words.map(reEsc).join('\\s+'), 'g')))
				for (let i = m.index!; i < m.index! + m[0].length; i++) if (!best[i] || best[i]!.rank < mk.rank) best[i] = mk;
		}
	const out: Segment[] = [];
	for (let i = 0; i < chars.length; ) {
		let j = i;
		while (j < chars.length && best[j] === best[i]) j++;
		out.push({ text: chars.slice(i, j).join(''), mark: best[i] });
		i = j;
	}
	return out;
}

export function worstMark(text: string, marks: Mark[]): Mark | null {
	let worst: Mark | null = null;
	for (const seg of segments(text, marks)) if (seg.mark && (!worst || seg.mark.rank > worst.rank)) worst = seg.mark;
	return worst;
}

/** Split an OCR transcript into chat lines; `side` is who wrote it (left = seller). */
export function chatLines(text: string | null): { side: string; content: string }[] {
	const rows = [];
	for (const line of (text || '').split('\n')) {
		const m = line.match(TAG);
		const content = m ? m[2] : line;
		if (content.trim()) rows.push({ side: m ? m[1] : 'plain', content });
	}
	return rows;
}
