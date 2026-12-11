import { CHECK_NAME } from '../../lib/format.ts';
import type { ChatEvent, Assessment, Check } from '../../shared/api/client.ts';

export type Outcome = 'done' | 'error' | 'stopped';
type Step = { label: string; target?: string; detail?: string };
export type Activity = { steps: Step[]; outcome?: Outcome; seconds?: number };

const STAGES: Record<string, string> = {
	extracting: 'Trích dữ kiện từ bằng chứng',
	extract_failed: 'Trích dữ kiện không thành công',
	detect: 'Kiểm tra dấu hiệu rủi ro',
	lookup: 'Đối chiếu thông tin tra cứu',
	rules: 'Đối chiếu các quy tắc rủi ro',
	investigate: 'Điều tra bằng chứng',
	load_case: 'Đã đọc hồ sơ vụ việc',
	rule_signals: 'Đã tổng hợp dấu hiệu cần kiểm tra',
	plan: 'Đã chọn bước kiểm tra tiếp theo',
	summarize: 'Đã tổng hợp kết quả công cụ',
	develop: 'Đã đối chiếu thông tin mới với hồ sơ',
	judge: 'Đã đánh giá bằng chứng',
	verify: 'Đã kiểm tra các trích dẫn cho kết luận',
	thinking: 'Xử lý câu hỏi',
	answering: 'Soạn câu trả lời',
};
const TOOLS: Record<string, string> = {
	web_search: 'Tìm kiếm trên web', fetch_page: 'Đọc trang web', analyze_content: 'Phân tích nội dung',
	check_url_reputation: 'Tra cứu độ tin cậy của URL', expand_short_link: 'Kiểm tra đích của link rút gọn',
	check_official_domain: 'Đối chiếu tên miền chính thức', lookup_threat_intel: 'Tra cứu dữ liệu cảnh báo',
	check_bank_account: 'Kiểm tra tài khoản ngân hàng', find_place: 'Tra cứu địa điểm',
	check_market_price: 'Đối chiếu giá thị trường', parse_vietqr: 'Đọc thông tin VietQR',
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
			&& a.steps.every((s: Step) => s && typeof s.label === 'string' && (s.detail === undefined || typeof s.detail === 'string'))) return a;
	} catch { /* The conversation also works with browser storage disabled. */ }
}

export function recordActivity(caseId: string, publish: (a: Activity) => void) {
	let messageId: number | undefined;
	let sawAssessment = false;
	let closed = false;
	const start = Date.now();
	const steps: Step[] = [];
	const pending = new Map<string, number[]>();
	const emit = () => publish({ steps: [...steps] });
	const step = (label: string) => {
		steps.push({ label });
		emit();
	};
	const assessment = (a: Assessment) => {
		if (sawAssessment) return;
		sawAssessment = true;
		steps.push({ label: 'Đọc kết quả đánh giá của vụ việc' });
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
			steps.push({ label: `Đọc kết quả ${CHECK_NAME[name]}`, detail: detail.join(' · ') });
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
			const label = Object.hasOwn(TOOLS, e.name) ? TOOLS[e.name] : 'Gọi công cụ';
			if (e.type === 'tool_call') {
				const queue = pending.get(key) ?? [];
				queue.push(steps.length);
				pending.set(key, queue);
				steps.push({ label, target: toolTarget(e.name, e.arguments) });
				emit();
			} else {
				const idx = pending.get(key)?.shift() ?? steps.length;
				steps[idx] = { ...steps[idx], label, detail: resultLabel(e.result) };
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
			try { sessionStorage.setItem(`activity:${caseId}:${messageId}`, JSON.stringify({ ...activity, steps: steps.map(({ label, detail }) => ({ label, detail })) })); } catch { /* Storage can be full. */ }
		}
	};
	return { step, event, assessment, finish };
}
export type Recorder = ReturnType<typeof recordActivity>;
