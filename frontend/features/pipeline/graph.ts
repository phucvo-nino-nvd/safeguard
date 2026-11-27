import type { IconName } from '../../components/icon.tsx';
import type { Assessment } from '../../shared/api/client.ts';
import { VERDICT } from '../../lib/format.ts';

export type Phase = 'wait' | 'run' | 'done';
export type Status = 'ok' | 'hit' | 'nomatch' | 'off' | 'err';
export type FlowNode = {
	id: string;
	col: number;
	icon: IconName;
	title: string;
	sub?: string;
	from: string[];
	phase: Phase;
	st?: Status;
	note?: string;
	score?: number;
	sev?: string;
};
export type InputKind = 'image' | 'url' | 'text' | 'eml';
export type Input = { key: string; kind: InputKind; name: string; phase: Phase; artifactId?: string; error?: string; blocks?: number };
export type Step = { phase: Phase; st?: Status; note?: string };
export type Run = { inputs: Input[]; extract: Step; scoring: Phase; a?: Assessment; failed?: string };

const INPUT: Record<InputKind, { icon: IconName; sub: string }> = {
	image: { icon: 'image', sub: 'Ảnh chụp' },
	url: { icon: 'link', sub: 'Link' },
	text: { icon: 'chat-text', sub: 'Chữ dán vào' },
	eml: { icon: 'envelope', sub: 'Email' },
};
const READER: Partial<Record<InputKind, { icon: IconName; title: string; sub: string }>> = {
	image: { icon: 'scan', title: 'Đọc chữ', sub: 'Datalab' },
	url: { icon: 'link-break', title: 'Phân tích link', sub: 'không mở trang' },
	eml: { icon: 'envelope', title: 'Phân tích email', sub: 'header, link, tệp' },
};
const CHECK: Record<string, { icon: IconName; title: string }> = {
	blacklist: { icon: 'list-magnifying-glass', title: 'Danh sách cảnh báo' },
	web_search: { icon: 'globe', title: 'Tìm web' },
	bank_account_reputation: { icon: 'list-magnifying-glass', title: 'Tra số tài khoản' },
	market_price: { icon: 'globe', title: 'Giá thị trường' },
	reverse_image: { icon: 'image', title: 'Tìm ngược ảnh' },
};
const NONE = { st: 'nomatch' as const, note: 'không thấy · không có nghĩa là an toàn' };

const isTxn = (id: string) => id.startsWith('TXN_');
const titles = (list: { title: string }[]) => list.slice(0, 2).map((r) => r.title).join(' · ');
const found = (list: { title: string }[]) => ({ st: 'hit' as const, note: `${list.length} dấu hiệu · ${titles(list)}` });

export const inputKind = (kind: string | null): InputKind => (kind === 'image' || kind === 'url' || kind === 'eml' ? kind : 'text');

function readResult(inp: Input, a?: Assessment): Partial<FlowNode> {
	if (inp.error) return { st: 'err', note: inp.error };
	if (inp.kind === 'image')
		return inp.blocks ? { st: 'ok', note: `${inp.blocks} khối chữ` } : { st: 'off', note: 'chưa đọc được chữ: ảnh không có chữ hoặc chưa bật đọc ảnh' };
	if (!a) return { st: 'ok', note: 'đã phân tích' };
	const hits = a.reasons.filter((r) => r.where.some((w) => w.evidence_id === inp.artifactId));
	return hits.length ? found(hits) : NONE;
}

export function buildGraph({ inputs, extract, scoring, a, failed }: Run): FlowNode[] {
	const done = scoring === 'done' ? a : undefined;
	const nodes: FlowNode[] = [];
	const intoExtract: string[] = [];
	for (const inp of inputs) {
		nodes.push({ id: inp.key, col: 0, icon: INPUT[inp.kind].icon, title: inp.name, sub: INPUT[inp.kind].sub, from: [], phase: 'done' });
		const reader = READER[inp.kind];
		if (!reader) {
			intoExtract.push(inp.key);
			continue;
		}
		const id = `${inp.key}-read`;
		nodes.push({ id, col: 1, ...reader, from: [inp.key], phase: inp.phase, ...(inp.phase === 'done' ? readResult(inp, done) : {}) });
		intoExtract.push(id);
	}
	nodes.push({ id: 'extract', col: 2, icon: 'brackets-curly', title: 'Trích dữ kiện', sub: 'giá, cọc, cách trả', from: intoExtract, ...extract });

	const checks: FlowNode[] = [
		{ id: 'detect', col: 3, icon: 'warning', title: 'Dấu hiệu lừa đảo', from: ['extract'], phase: scoring },
		{ id: 'rules', col: 3, icon: 'scales', title: 'Luật giao dịch', from: ['extract'], phase: scoring },
	];
	if (done) {
		const plain = done.reasons.filter((r) => !isTxn(r.finding_id));
		const txn = done.reasons.filter((r) => isTxn(r.finding_id));
		Object.assign(checks[0], plain.length ? found(plain) : NONE);
		Object.assign(checks[1], !done.facts_version ? { st: 'off', note: 'chưa có dữ kiện giao dịch' } : txn.length ? found(txn) : NONE);
		for (const [c, meta] of Object.entries(CHECK)) {
			const ran = (done.checks ?? []).filter((k) => k.check === c && k.status !== 'not_checked');
			if (!ran.length) continue;
			const hit = ran.find((k) => k.status === 'hit');
			const res = hit
				? { st: 'hit' as const, note: hit.detail ?? 'có kết quả' }
				: ran.some((k) => k.status === 'no_match')
					? NONE
					: { st: 'err' as const, note: ran[0].detail ?? 'lỗi công cụ' };
			checks.push({ id: `ck-${c}`, col: 3, ...meta, from: ['extract'], phase: 'done', ...res });
		}
	} else if (scoring === 'done' && failed) for (const c of checks) Object.assign(c, { st: 'err', note: failed });
	nodes.push(...checks);

	const v = done ? VERDICT[done.verdict] : undefined;
	nodes.push({
		id: 'score',
		col: 4,
		icon: 'gauge',
		title: 'Chấm điểm',
		from: checks.map((c) => c.id),
		phase: scoring,
		score: done ? Math.round(done.score) : undefined,
		sev: v?.sev,
		note: done ? (v?.label ?? done.verdict) : failed,
		st: !done && failed && scoring === 'done' ? 'err' : undefined,
	});
	return nodes;
}
