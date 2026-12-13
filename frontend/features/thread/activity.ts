import type { IconName } from '../../components/icon.tsx';
import { CHECK_NAME } from '../../lib/format.ts';
import type { ChatEvent, Assessment, Check } from '../../shared/api/client.ts';

export type Outcome = 'done' | 'error' | 'stopped';
type Action = { label: string; icon: IconName };
type Step = Action & { target?: string; detail?: string };
export type Activity = { steps: Step[]; thinking?: boolean; outcome?: Outcome; seconds?: number };

const CHECK_ICON: Partial<Record<Check['check'], IconName>> = {
	blacklist: 'list-magnifying-glass', web_search: 'globe', bank_account_reputation: 'list-magnifying-glass', market_price: 'globe', reverse_image: 'image',
	product_vision: 'image', vietqr: 'scan', channel_trust: 'shield-check', deep_probe: 'globe',
};

const KIND_ICON: Record<Check['kind'], IconName> = {
	phone: 'phone-call', email: 'envelope', domain: 'globe', link: 'link', image: 'image', address: 'globe',
	vietqr: 'scan', bank_account: 'list-magnifying-glass', channel: 'shield-check', product: 'image',
};

const STAGES: Record<string, Action> = {
	extracting: { label: 'Trích dữ kiện từ bằng chứng', icon: 'scan' },
	extract_failed: { label: 'Trích dữ kiện không thành công', icon: 'warning' },
	detect: { label: 'Kiểm tra dấu hiệu rủi ro', icon: 'shield-warning' },
	lookup: { label: 'Đối chiếu thông tin tra cứu', icon: 'list-magnifying-glass' },
	rules: { label: 'Đối chiếu các quy tắc rủi ro', icon: 'scales' },
	investigate: { label: 'Điều tra bằng chứng', icon: 'magnifying-glass' },
	decide: { label: 'Đã đánh giá bằng chứng và chọn bước tiếp theo', icon: 'scales' },
	load_case: { label: 'Đã đọc hồ sơ vụ việc', icon: 'list' },
	rule_signals: { label: 'Đã tổng hợp dấu hiệu cần kiểm tra', icon: 'shield-warning' },
	plan: { label: 'Đã chọn bước kiểm tra tiếp theo', icon: 'list' },
	summarize: { label: 'Đã tổng hợp kết quả công cụ', icon: 'note-pencil' },
	develop: { label: 'Đã đối chiếu thông tin mới với hồ sơ', icon: 'list-magnifying-glass' },
	judge: { label: 'Đã đánh giá bằng chứng', icon: 'scales' },
	verify: { label: 'Đã kiểm tra các trích dẫn cho kết luận', icon: 'shield-check' },
	thinking: { label: 'Xử lý câu hỏi', icon: 'sparkle' },
	answering: { label: 'Soạn câu trả lời', icon: 'pencil-simple' },
};
const TOOLS: Record<string, Action> = {
	phish_agent: { label: 'Đối chiếu thương hiệu và tên miền', icon: 'shield-check' },
	check_transaction: { label: 'Kiểm tra dấu hiệu trong giao dịch', icon: 'shield-warning' },
	web_search: { label: 'Tìm kiếm trên web', icon: 'magnifying-glass' },
	fetch_page: { label: 'Đọc trang web', icon: 'globe' },
	analyze_content: { label: 'Phân tích nội dung', icon: 'scan' },
	check_url_reputation: { label: 'Tra cứu độ tin cậy của URL', icon: 'link' },
	expand_short_link: { label: 'Kiểm tra đích của link rút gọn', icon: 'link-break' },
	check_official_domain: { label: 'Đối chiếu tên miền chính thức', icon: 'shield-check' },
	lookup_threat_intel: { label: 'Tra cứu dữ liệu cảnh báo', icon: 'shield-warning' },
	check_bank_account: { label: 'Kiểm tra tài khoản ngân hàng', icon: 'list-magnifying-glass' },
	find_place: { label: 'Tra cứu địa điểm', icon: 'globe' },
	check_market_price: { label: 'Đối chiếu giá thị trường', icon: 'gauge' },
	parse_vietqr: { label: 'Đọc thông tin VietQR', icon: 'scan' },
};

function resultLabel(result: unknown): string {
	const r = result as { status?: string; error?: unknown; results?: unknown[] } | null;
	if (r?.error || r?.status === 'tool_error') return 'Gặp lỗi khi tra cứu';
	if (r?.status === 'not_checked' || r?.status === 'skipped') return 'Chưa thực hiện được';
	if (r?.status === 'hit') return 'Có kết quả được đánh dấu';
	if (r?.status === 'no_match' || r?.status === 'miss') return 'Không tìm thấy kết quả khớp';
	if (Array.isArray(r?.results)) return `${r.results.length} kết quả`;
	return 'Đã nhận kết quả';
}

function toolTarget(name: string, args?: Record<string, unknown>): string | undefined {
	if (name === 'web_search' && typeof args?.query === 'string') return args.query.slice(0, 160);
	const url = args?.url ?? args?.domain_or_url;
	if (typeof url !== 'string') return;
	try { return new URL(url.includes('://') ? url : 'https://' + url).hostname; } catch { return; }
}

export function savedActivity(caseId: string, messageId?: number): Activity | undefined {
	if (!messageId) return;
	try {
		const a = JSON.parse(sessionStorage.getItem(`activity:${caseId}:${messageId}`) || 'null');
		if (a && ['done', 'error', 'stopped'].includes(a.outcome) && Array.isArray(a.steps)
			&& a.steps.every((s: Step) => s && typeof s.label === 'string' && (s.detail === undefined || typeof s.detail === 'string'))) {
			const known = [...Object.values(STAGES), ...Object.values(TOOLS)];
			for (const s of a.steps)
				if (typeof s.icon !== 'string') s.icon = known.find(action => action.label === s.label)?.icon ?? 'list';
			return a;
		}
	} catch { /* The conversation also works with browser storage disabled. */ }
}

export function recordActivity(caseId: string, publish: (a: Activity) => void) {
	let messageId: number | undefined;
	let sawAssessment = false;
	let closed = false;
	const start = Date.now();
	const steps: Step[] = [];
	const pending = new Map<string, number[]>();
	const emit = () => publish({ steps: [...steps], thinking: steps.at(-1) === STAGES.thinking });
	const step = (action: Action) => {
		steps.push(action);
		emit();
	};
	const assessment = (a: Assessment) => {
		if (sawAssessment) return;
		sawAssessment = true;
		steps.push({ label: 'Đọc kết quả đánh giá của vụ việc', icon: 'list' });
		const checks = new Map<Check['check'], Check[]>();
		for (const c of a.checks ?? []) {
			if (c.status === 'not_checked') continue;
			const group = checks.get(c.check) ?? [];
			group.push(c);
			checks.set(c.check, group);
		}
		for (const [name, group] of checks) {
			const hits = group.filter(c => c.status === 'hit').length;
			const errors = group.filter(c => c.status === 'tool_error').length;
			const detail = [`${group.length} mục`];
			if (hits) detail.push(`${hits} mục được đánh dấu`);
			if (errors) detail.push(`${errors} lỗi tra cứu`);
			steps.push({ label: `Đọc kết quả ${CHECK_NAME[name]}`, icon: CHECK_ICON[name] ?? KIND_ICON[group[0].kind], detail: detail.join(' · ') });
		}
		emit();
	};
	const event = (e: ChatEvent) => {
		if (e.type === 'turn') {
			messageId = e.message_id;
		} else if (e.type === 'case') {
			assessment(e.assessment);
		} else if (e.type === 'status') {
			const key = e.stage === 'assessing' || e.stage === 'investigation_step' ? e.name : e.stage;
			if (key && Object.hasOwn(STAGES, key)) step(STAGES[key]);
		} else if (e.type === 'tool_call' || e.type === 'tool_result') {
			const key = e.call_id || e.name;
			const action: Action = Object.hasOwn(TOOLS, e.name) ? TOOLS[e.name] : { label: 'Gọi công cụ', icon: 'gear-six' };
			if (e.type === 'tool_call') {
				const queue = pending.get(key) ?? [];
				queue.push(steps.length);
				pending.set(key, queue);
				steps.push({ ...action, target: toolTarget(e.name, e.arguments) });
				emit();
			} else {
				const idx = pending.get(key)?.shift() ?? steps.length;
				steps[idx] = { ...steps[idx], ...action, detail: resultLabel(e.result) };
				emit();
			}
		}
	};
	const finish = (outcome: Outcome) => {
		if (closed) return;
		closed = true;
		for (const queue of pending.values())
			for (const idx of queue) steps[idx] = { ...steps[idx], detail: 'Chưa nhận được kết quả' };
		const activity = { steps: [...steps], outcome, seconds: Math.max(0, Math.round((Date.now() - start) / 1000)) };
		publish(activity);
		if (messageId) {
			try { sessionStorage.setItem(`activity:${caseId}:${messageId}`, JSON.stringify({ ...activity, steps: steps.map(({ label, icon, detail }) => ({ label, icon, detail })) })); } catch { /* Storage can be full. */ }
		}
	};
	return { step, event, assessment, finish };
}
export type Recorder = ReturnType<typeof recordActivity>;
