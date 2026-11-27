// Accent/case-insensitive marking of the quotes each reason points at. One folded char per
// original char, so regex indices on the folded text map straight back to the original.
// Pure (no React, no aliases) so node --test can run it directly.

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const TAG = /^\[(left|right|center)\] ?(.*)$/;

export type Mark = { quote: string; rank: number; sev: string; title: string; id?: string; advice?: string | null; note?: string | null };
type Segment = { text: string; mark: Mark | null };
type Where = { evidence_id: string; quote: string | null; note?: string | null };
type ReasonLike = { severity: string; title: string; where: Where[]; finding_id?: string; advice?: string | null };

const fold1 = (c: string) => {
	if (c === 'đ' || c === 'Đ') return 'd';
	const b = c.normalize('NFD')[0].toLowerCase();
	return b.length === 1 ? b : c;
};
const reEsc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function marksByEvidence(reasons: ReasonLike[]): Record<string, Mark[]> {
	const m: Record<string, Mark[]> = {};
	for (const r of reasons)
		for (const w of r.where)
			if (w.quote) (m[w.evidence_id] ??= []).push({ quote: w.quote, rank: RANK[r.severity] ?? 1, sev: r.severity, title: r.title, id: r.finding_id, advice: r.advice, note: w.note });
	return m;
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
