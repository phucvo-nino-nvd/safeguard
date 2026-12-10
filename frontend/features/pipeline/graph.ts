import type { IconName } from '../../components/icon.tsx';
import type { LogoKey } from './logo.tsx';
import type { Assessment, Check } from '../../shared/api/client.ts';
import { checkChip, EMAIL_ONLY, NOT_CHECKED, SEV, TOOL, VERDICT } from '../../lib/format.ts';

export type Phase = 'wait' | 'run' | 'done';
export type Status = 'ok' | 'hit' | 'nomatch' | 'off' | 'err';
export type InputKind = 'image' | 'audio' | 'url' | 'text' | 'eml';
export type Input = { key: string; kind: InputKind; name: string; phase: Phase; artifactId?: string; error?: string; blocks?: number };
export type Step = { phase: Phase; st?: Status; note?: string };
export type AssistTool = { name: string; label: string; phase: Phase };
export type Run = { inputs: Input[]; extract: Step; scoring: Phase; a?: Assessment; failed?: string; tools?: AssistTool[]; assessing?: string };

export const INPUT_ICON: Record<InputKind, IconName> = { image: 'image', audio: 'microphone', url: 'link', text: 'chat-text', eml: 'envelope' };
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

const found = (list: { title: string }[]) => ({ st: 'hit' as const, note: `${list.length} dấu hiệu · ${list.slice(0, 2).map((r) => r.title).join(' · ')}` });

export const inputKind = (kind: string | null): InputKind => (kind === 'image' || kind === 'audio' || kind === 'url' || kind === 'eml' ? kind : 'text');

function readResult(x: Input, a?: Assessment): { st: Status; note: string } {
	if (x.error) return { st: 'err', note: x.error };
	if (x.kind === 'image') return x.blocks ? { st: 'ok', note: `${x.blocks} khối chữ` } : { st: 'off', note: 'chưa đọc được chữ: ảnh không có chữ hoặc chưa bật đọc ảnh' };
	if (!a) return { st: 'ok', note: 'đã phân tích' };
	const hits = a.reasons.filter((r) => r.where.some((w) => w.evidence_id === x.artifactId));
	return hits.length ? found(hits) : NONE;
}

export const hostOf = (url: string) => {
	try {
		return new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, '');
	} catch {
		return url;
	}
};

const phaseOf = (group: Input[]): Phase =>
	group.every((x) => x.phase === 'done') ? 'done' : group.every((x) => x.phase === 'wait') ? 'wait' : 'run';

export function scoreOf({ scoring, a, failed }: Run) {
	const done = scoring === 'done' ? a : undefined;
	const v = done?.verdict ? VERDICT[done.verdict] : undefined;
	return { phase: scoring, score: done?.score != null ? Math.round(done.score) : undefined, sev: v?.sev, note: done ? (v?.label ?? done.verdict ?? NO_VERDICT) : failed, err: !done && !!failed && scoring === 'done' };
}
export type Score = ReturnType<typeof scoreOf>;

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
const assistLeaf = (t: AssistTool, i: number): Leaf => ({ id: `a${i}-${t.name}`, icon: 'globe', logo: ASSIST_LOGO[t.name] ?? 'agent', title: t.label, sub: 'Trợ lý', st: t.phase === 'done' ? 'ok' : 'off', note: t.label });
const INPUT_LOGO: Record<InputKind, LogoKey | undefined> = { image: 'ocr', audio: 'stt', url: 'link', text: undefined, eml: 'mail' };

export const checkArt = (c: Check) => ({ icon: CHECK[c.check]?.icon ?? KIND_ICON[c.kind], logo: LOGO[c.check] });
export const toolArt = (name: string) => ({ icon: 'shield-check' as IconName, logo: LOGO[name] });

const checkLeaf = (c: Check, i: number): Leaf => {
	const chip = checkChip(c);
	return {
		id: `c${i}`,
		...checkArt(c),
		title: chip.name,
		sub: c.check === 'deep_probe' ? hostOf(c.target) : c.target,
		st: CHECK_ST[c.status],
		note: c.detail && c.detail !== chip.state ? `${chip.state} · ${c.detail}` : chip.state,
		url: c.url ?? undefined,
	};
};

const READ_BY: Record<InputKind, string> = { image: 'Datalab OCR', audio: 'Call-Shield STT', url: 'Phân tích link', text: 'Chữ dán vào', eml: 'Phân tích email' };

const inputLeaf = (x: Input, a?: Assessment): Leaf => ({ id: x.key, icon: INPUT_ICON[x.kind], logo: INPUT_LOGO[x.kind], title: x.kind === 'url' ? hostOf(x.name) : x.name, sub: READ_BY[x.kind], ...readResult(x, a) });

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

const STAGES = ['detect', 'lookup', 'rules', 'investigate'];
const NO_VERDICT = 'Chưa có kết luận';

export function buildTree({ inputs, extract, scoring, a, failed, tools = [], assessing }: Run): Branch[] {
	const done = scoring === 'done' || assessing ? a : undefined;
	const at = STAGES.indexOf(assessing ?? '');
	const stage = (id: string, busy = false): Phase => (busy ? 'run' : scoring !== 'run' || at < 0 ? scoring : STAGES.indexOf(id) < at ? 'done' : STAGES.indexOf(id) === at ? 'run' : 'wait');
	const assist = (detect: boolean) => tools.filter((t) => (t.name === 'analyze_content') === detect);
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
		{ id: 'detect', icon: 'shield-check', title: 'Bộ phát hiện', phase: stage('detect', assist(true).some((t) => t.phase === 'run')), leaves: [...assist(true).map(assistLeaf), ...(done ? toolLeaves(done, inputs.some((x) => x.kind === 'eml')) : [])] },
		{
			id: 'lookup', icon: 'list-magnifying-glass', title: 'Tra cứu ngoài', phase: stage('lookup', assist(false).some((t) => t.phase === 'run')),
			leaves: [
				...assist(false).map(assistLeaf),
				...pick((c) => c.check !== 'deep_probe'),
				...skipped.map((n) => ({ id: `n-${n}`, icon: CHECK[n]?.icon ?? 'list-magnifying-glass', logo: LOGO[n], title: CHECK[n]?.title ?? n, sub: NOT_CHECKED[n]?.short, st: 'off' as const, note: NOT_CHECKED[n]?.long })),
			],
		},
		{ id: 'deep', icon: 'globe', title: 'Điều tra sâu', phase: stage('lookup'), leaves: pick((c) => c.check === 'deep_probe') },
		{
			id: 'score', icon: 'gauge', title: 'Agent kết luận', phase: stage('investigate', at === STAGES.indexOf('rules')),
			leaves: (done?.reasons ?? []).map((r, i) => ({
				id: `r${i}`, icon: r.finding_id.startsWith('TXN_SE_') ? 'shield-warning' : r.finding_id.startsWith('TXN_') ? 'scales' : 'warning',
				logo: r.finding_id.startsWith('TXN_') ? undefined : 'feed',
				title: r.title, sub: SEV[r.severity], st: 'hit', note: r.explanation, quote: r.where.find((w) => w.quote)?.quote ?? undefined,
			})),
		},
	];
	return branches
		.filter((b) => b.phase !== 'done' || b.leaves.length || b.id === 'score' || b.id === 'intake')
		.map((b) => ({ ...b, st: b.phase !== 'done' ? undefined : failed && !done && b.id !== 'intake' ? 'err' : roll(b.leaves) }));
}
