import type { IconName } from '../../components/icon.tsx';
import type { LogoKey } from './logo.tsx';
import type { Assessment, Check } from '../../shared/api/client.ts';
import { checkChip, EMAIL_ONLY, NOT_CHECKED, SEV, TOOL, VERDICT } from '../../lib/format.ts';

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
export type AssistTool = { name: string; label: string; phase: Phase };
export type Run = { inputs: Input[]; extract: Step; scoring: Phase; a?: Assessment; failed?: string; tools?: AssistTool[]; live?: string };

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

export type Leaf = { id: string; icon: IconName; logo?: LogoKey; title: string; sub?: string; st: Status; note?: string; quote?: string; url?: string };
export type Branch = { id: string; icon: IconName; title: string; phase: Phase; st?: Status; leaves: Leaf[] };

const CHECK_ST: Record<Check['status'], Status> = { hit: 'hit', ok: 'ok', no_match: 'nomatch', miss: 'off', not_checked: 'off', tool_error: 'err' };
const KIND_ICON: Record<Check['kind'], IconName> = {
	phone: 'phone-call', email: 'envelope', domain: 'globe', link: 'link', image: 'image', address: 'globe',
	vietqr: 'scan', bank_account: 'list-magnifying-glass', channel: 'shield-check', product: 'image',
};

const LOGO: Record<string, LogoKey> = {
	blacklist: 'feed', threat_intel: 'feed', domain_age: 'whois', safe_browsing: 'safebrowsing', urlhaus: 'urlhaus', virustotal: 'virustotal',
	expand: 'link', url_analyzer: 'link', platform_verify: 'link', reverse_image: 'lens', web_search: 'search', market_price: 'search', bank_account_reputation: 'search',
	geocode: 'maps', same_area: 'maps', place_reviews: 'maps', vietqr: 'vietqr', product_vision: 'agent', deep_probe: 'agent', ai_authorship: 'agent', scam_patterns: 'agent',
	web_live: 'reader', header_forensics: 'mail', attachment_analyzer: 'mail',
};
const ASSIST_LOGO: Record<string, LogoKey> = { web_search: 'search', fetch_page: 'reader', analyze_content: 'agent' };
const INPUT_LOGO: Record<InputKind, LogoKey | undefined> = { image: 'ocr', audio: 'stt', url: 'link', text: undefined, eml: 'mail' };

export const checkArt = (c: Check) => ({ icon: CHECK[c.check]?.icon ?? KIND_ICON[c.kind], logo: LOGO[c.check] });
export const toolArt = (name: string) => ({ icon: 'shield-check' as IconName, logo: LOGO[name] });

const checkLeaf = (c: Check, i: number): Leaf => {
	const chip = checkChip(c);
	return {
		id: `c${i}`,
		icon: CHECK[c.check]?.icon ?? KIND_ICON[c.kind],
		logo: LOGO[c.check],
		title: chip.name,
		sub: c.check === 'deep_probe' ? hostOf(c.target) : c.target,
		st: CHECK_ST[c.status],
		note: c.detail && c.detail !== chip.state ? `${chip.state} · ${c.detail}` : chip.state,
		url: c.url ?? undefined,
	};
};

const READ_BY: Record<InputKind, string> = { image: 'Datalab OCR', audio: 'Call-Shield STT', url: 'Phân tích link', text: 'Chữ dán vào', eml: 'Phân tích email' };

const inputLeaf = (x: Input, a?: Assessment): Leaf => {
	const r = readResult([x], a);
	return { id: x.key, icon: INPUT[x.kind].icon, logo: INPUT_LOGO[x.kind], title: x.kind === 'url' ? hostOf(x.name) : x.name, sub: READ_BY[x.kind], st: (r.st as Status) ?? 'ok', note: r.note };
};

const roll = (leaves: Leaf[]): Status =>
	leaves.some((l) => l.st === 'hit') ? 'hit' : leaves.some((l) => l.st === 'err') ? 'err' : !leaves.length ? 'nomatch' : leaves.every((l) => l.st === 'off') ? 'off' : 'ok';

function toolLeaves(a: Assessment, email: boolean): Leaf[] {
	const runs = a.evidence.flatMap((e) => e.tools ?? []).filter((t) => email || !EMAIL_ONLY.has(t.name));
	return [...new Set(runs.map((t) => t.name))].map((name) => {
		const mine = runs.filter((t) => t.name === name);
		const found = [...new Set(mine.flatMap((t) => t.found))];
		const st: Status = found.length ? 'hit' : mine.some((t) => t.status === 'error') ? 'err' : mine.every((t) => t.status !== 'ok') ? 'off' : 'nomatch';
		const note = found.length ? found.join(' · ') : st === 'err' ? 'lỗi khi chạy' : st === 'off' ? 'đang tắt hoặc bỏ qua' : NONE.note;
		return { id: `t-${name}`, icon: 'shield-check', logo: LOGO[name], title: TOOL[name] ?? name, sub: name, st, note };
	});
}

export function buildTree({ inputs, extract, scoring, a, failed, tools = [] }: Run): Branch[] {
	const done = scoring === 'done' ? a : undefined;
	const checks = done?.checks ?? [];
	const ran = checks.map(checkLeaf);
	const pick = (keep: (c: Check) => boolean) => ran.filter((_, i) => keep(checks[i]));
	const skipped = (done?.not_checked ?? []).filter((n) => !checks.some((c) => c.check === n));
	const branches: Branch[] = [
		{ id: 'intake', icon: 'image', title: 'Tiếp nhận', phase: phaseOf(inputs), leaves: inputs.map((x) => inputLeaf(x, done)) },
		{
			id: 'extract', icon: 'brackets-curly', title: 'Trích dữ kiện', phase: extract.phase,
			leaves: (done?.evidence ?? []).map((e, i) => {
				const facts = e.facts ?? [];
				return { id: `x${i}-${e.evidence_id}`, icon: 'brackets-curly' as const, logo: 'agent' as const, title: e.file === 'pasted text' ? 'Chữ dán vào' : (e.file ?? e.evidence_id), sub: `LLM · ${facts.length} dữ kiện`, st: facts.length ? ('ok' as const) : ('nomatch' as const), note: facts.join(' · ') || NONE.note };
			}),
		},
		{ id: 'detect', icon: 'shield-check', title: 'Bộ phát hiện', phase: scoring, leaves: done ? toolLeaves(done, inputs.some((x) => x.kind === 'eml')) : [] },
		{
			id: 'lookup', icon: 'list-magnifying-glass', title: 'Tra cứu ngoài', phase: tools.some((t) => t.phase === 'run') ? 'run' : scoring,
			leaves: [
				...tools.map((t, i) => ({ id: `a${i}-${t.name}`, icon: 'globe' as const, logo: ASSIST_LOGO[t.name] ?? ('agent' as const), title: t.label, sub: 'Trợ lý', st: t.phase === 'done' ? ('ok' as const) : ('off' as const), note: t.label })),
				...pick((c) => c.check !== 'deep_probe'),
				...skipped.map((n) => ({ id: `n-${n}`, icon: CHECK[n]?.icon ?? 'list-magnifying-glass', logo: LOGO[n], title: CHECK[n]?.title ?? n, sub: NOT_CHECKED[n]?.short, st: 'off' as const, note: NOT_CHECKED[n]?.long })),
			],
		},
		{ id: 'deep', icon: 'globe', title: 'Điều tra sâu', phase: scoring, leaves: pick((c) => c.check === 'deep_probe') },
		{
			id: 'score', icon: 'gauge', title: 'Chấm điểm', phase: scoring,
			leaves: (done?.reasons ?? []).map((r, i) => ({
				id: `r${i}`, icon: r.finding_id.startsWith('TXN_SE_') ? 'shield-warning' : isTxn(r.finding_id) ? 'scales' : 'warning',
				title: r.title, sub: SEV[r.severity], st: 'hit', note: r.explanation, quote: r.where.find((w) => w.quote)?.quote ?? undefined,
			})),
		},
	];
	return branches
		.filter((b) => b.phase !== 'done' || b.leaves.length || b.id === 'score' || b.id === 'intake')
		.map((b) => ({ ...b, st: b.phase !== 'done' ? undefined : failed && !done && b.id !== 'intake' ? 'err' : roll(b.leaves) }));
}
