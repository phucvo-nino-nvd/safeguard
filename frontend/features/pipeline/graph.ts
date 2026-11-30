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
	count?: number;
};
export type InputKind = 'image' | 'audio' | 'url' | 'text' | 'eml';
export type Input = { key: string; kind: InputKind; name: string; phase: Phase; artifactId?: string; error?: string; blocks?: number };
export type Step = { phase: Phase; st?: Status; note?: string };
export type Run = { inputs: Input[]; extract: Step; scoring: Phase; a?: Assessment; failed?: string };

const INPUT: Record<InputKind, { icon: IconName; sub: string; many: string }> = {
	image: { icon: 'image', sub: 'Ảnh chụp', many: 'ảnh chụp' },
	audio: { icon: 'microphone', sub: 'Ghi âm', many: 'file ghi âm' },
	url: { icon: 'link', sub: 'Link', many: 'link' },
	text: { icon: 'chat-text', sub: 'Chữ dán vào', many: 'đoạn chữ dán vào' },
	eml: { icon: 'envelope', sub: 'Email', many: 'email' },
};
const READER: Partial<Record<InputKind, { icon: IconName; title: string; sub: string }>> = {
	image: { icon: 'scan', title: 'Đọc chữ', sub: 'Datalab' },
	audio: { icon: 'microphone', title: 'Bóc băng cuộc gọi', sub: 'Call-Shield STT' },
	url: { icon: 'link-break', title: 'Phân tích link', sub: 'không mở trang' },
	eml: { icon: 'envelope', title: 'Phân tích email', sub: 'header, link, tệp' },
};
const CHECK: Record<string, { icon: IconName; title: string }> = {
	blacklist: { icon: 'list-magnifying-glass', title: 'Danh sách cảnh báo' },
	web_search: { icon: 'globe', title: 'Tìm web' },
	bank_account_reputation: { icon: 'list-magnifying-glass', title: 'Tra số tài khoản' },
	market_price: { icon: 'globe', title: 'Giá thị trường' },
	reverse_image: { icon: 'image', title: 'Tìm ngược ảnh' },
	product_vision: { icon: 'image', title: 'Soi ảnh AI Vision' },
	vietqr: { icon: 'scan', title: 'Giải mã VietQR' },
	channel_trust: { icon: 'shield-check', title: 'Độ tin cậy kênh bán' },
	deep_probe: { icon: 'globe', title: 'Điều tra sâu' },
};
const NONE = { st: 'nomatch' as const, note: 'không thấy · không có nghĩa là an toàn' };

const isTxn = (id: string) => id.startsWith('TXN_');
const titles = (list: { title: string }[]) => list.slice(0, 2).map((r) => r.title).join(' · ');
const found = (list: { title: string }[]) => ({ st: 'hit' as const, note: `${list.length} dấu hiệu · ${titles(list)}` });

export const inputKind = (kind: string | null): InputKind => (kind === 'image' || kind === 'audio' || kind === 'url' || kind === 'eml' ? kind : 'text');

function readResult(group: Input[], a?: Assessment): Partial<FlowNode> {
	const bad = group.filter((x) => x.error);
	const ok = group.filter((x) => !x.error);
	if (!ok.length) return { st: 'err', note: bad[0].error };
	const failed = bad.length ? ` · ${bad.length} lỗi` : '';
	if (group[0].kind === 'image') {
		const read = ok.filter((x) => x.blocks);
		const blocks = read.reduce((n, x) => n + (x.blocks ?? 0), 0);
		if (!read.length) return { st: bad.length ? 'err' : 'off', note: `chưa đọc được chữ: ảnh không có chữ hoặc chưa bật đọc ảnh${failed}` };
		return { st: bad.length ? 'err' : 'ok', note: `${blocks} khối chữ${group.length > 1 ? ` · ${read.length}/${group.length} ảnh` : ''}${failed}` };
	}
	if (!a) return { st: 'ok', note: `đã phân tích${failed}` };
	const ids = new Set(ok.map((x) => x.artifactId));
	const hits = a.reasons.filter((r) => r.where.some((w) => ids.has(w.evidence_id)));
	return hits.length ? found(hits) : NONE;
}

const hostOf = (url: string) => {
	try {
		return new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, '');
	} catch {
		return url;
	}
};

const phaseOf = (group: Input[]): Phase =>
	group.every((x) => x.phase === 'done') ? 'done' : group.every((x) => x.phase === 'wait') ? 'wait' : 'run';

export function buildGraph({ inputs, extract, scoring, a, failed }: Run): FlowNode[] {
	const done = scoring === 'done' ? a : undefined;
	const nodes: FlowNode[] = [];
	const intoExtract: string[] = [];
	const kinds = [...new Set(inputs.map((x) => x.kind))];
	for (const kind of kinds) {
		const group = inputs.filter((x) => x.kind === kind);
		const id = `in-${kind}`;
		const meta = INPUT[kind];
		const names = group.map((x) => (kind === 'url' ? hostOf(x.name) : x.name));
		const title = group.length === 1 ? names[0] : `${group.length} ${meta.many}`;
		const sub = group.length === 1 ? meta.sub : names.join(', ');
		nodes.push({ id, col: 0, icon: meta.icon, title, sub, from: [], phase: 'done', count: group.length });
		const reader = READER[kind];
		if (!reader) {
			intoExtract.push(id);
			continue;
		}
		const phase = phaseOf(group);
		nodes.push({ id: `${id}-read`, col: 1, ...reader, from: [id], phase, ...(phase === 'done' ? readResult(group, done) : {}) });
		intoExtract.push(`${id}-read`);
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
			const okItem = ran.find((k) => k.status === 'ok');
			const missItem = ran.find((k) => k.status === 'miss');
			const res = hit
				? { st: 'hit' as const, note: hit.detail ?? 'có cảnh báo' }
				: okItem
					? { st: 'ok' as const, note: okItem.detail ?? 'đã kiểm tra' }
					: ran.some((k) => k.status === 'no_match')
						? NONE
						: missItem
							? { st: 'off' as const, note: missItem.detail ?? 'chưa đủ dữ liệu' }
							: { st: 'err' as const, note: ran[0].detail ?? 'lỗi công cụ' };
			checks.push({ id: `ck-${c}`, col: 3, ...meta, from: ['extract'], phase: 'done', ...res });
		}
		const seReasons = done.reasons.filter((r) => r.finding_id.startsWith('TXN_SE_'));
		if (seReasons.length) {
			checks.push({ id: 'social-eng', col: 3, icon: 'shield-warning', title: 'Thao túng tâm lý', from: ['extract'], phase: 'done', ...found(seReasons) });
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
