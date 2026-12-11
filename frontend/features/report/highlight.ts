import type { Assessment, Check, Severity } from '../../shared/api/client.ts';
import { CHECK_NAME } from '../../lib/format.ts';

type Reason = Assessment['reasons'][number];
export type Mark = { quote: string; sev: Severity | 'hit'; text: string };
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0, hit: -1 };
const TAG = /^\[(left|right|center)\] ?(.*)$/;
const money = /\d+(?:[.,]\d+)*\s*(?:triệu(?: đồng)?|nghìn(?: đồng)?|ngàn(?: đồng)?|đồng|vnđ|vnd|đ|k)(?!\p{L})/iu;

function ruleText(reason: Reason, quote: string, context: string): string {
	const item = /\bmáy\b/iu.test(context) ? 'máy' : 'hàng';
	switch (reason.finding_id) {
		case 'TXN_DEPOSIT_BEFORE_INSPECTION': {
			if (reason.severity === 'low') return 'Người bán yêu cầu cọc một khoản nhỏ để giữ hàng cho buổi hẹn tại cửa hàng.';
			if (reason.severity === 'medium' && /qua xem|gặp mặt|xem (?:máy|hàng).*trực tiếp/iu.test(quote))
				return `Người bán đồng ý cho xem ${item} nhưng yêu cầu đặt cọc trước buổi hẹn.`;
			const terms = quote.match(/(?:đặt cọc|chuyển cọc|cọc)\s+(.+)/iu)?.[1] ?? '';
			const amount = terms.match(money);
			const deposit = amount?.index === 0 ? amount[0] : '';
			const deadline = terms.slice(deposit.length).match(/^\s*trong(?: vòng)?\s+(\d+\s*(?:phút|giờ|ngày))/iu)?.[1];
			const when = deadline ? ` trong vòng ${deadline},` : '';
			return `Người bán yêu cầu bạn cọc${deposit ? ' ' + deposit : ''}${when} trước khi xem ${item}.`;
		}
		case 'TXN_PRESSURE':
			return /người khác|khách khác/iu.test(quote)
				? 'Người bán giục bạn quyết định ngay bằng cách nhắc đến người mua khác.'
				: 'Người bán giục bạn quyết định ngay.';
		case 'TXN_AVOIDS_MEETING':
			return reason.severity === 'high' ? 'Người bán yêu cầu chuyển tiền trước và từ chối cho bạn xem hàng.' : 'Người bán né việc gặp mặt hoặc cho bạn xem hàng.';
		case 'TXN_ACCOUNT_NAME_MISMATCH':
			return 'Tên chủ tài khoản nhận tiền khác với tên người bán cung cấp trong cuộc trò chuyện.';
		case 'TXN_OTP_REQUEST':
			if (/\botp\b/iu.test(quote)) return /vừa nhận/iu.test(quote) ? 'Người bán yêu cầu bạn gửi mã OTP vừa nhận.' : 'Người bán yêu cầu bạn gửi mã OTP.';
			if (/mật khẩu/iu.test(quote)) return 'Người bán yêu cầu bạn cung cấp mật khẩu.';
			return reason.title;
		case 'TXN_PAY_TO_RECEIVE': {
			const request = quote.match(/(?:nạp|chuyển)(?: thêm)?\s+(.+)/iu)?.[1];
			const amount = request?.match(money);
			if (/rút/iu.test(quote) && amount?.index === 0)
				return `Bạn được yêu cầu ${/nạp/iu.test(quote) ? 'nạp' : 'chuyển'}${/thêm/iu.test(quote) ? ' thêm' : ''} ${amount[0]} để rút tiền.`;
			return 'Bạn được yêu cầu chuyển tiền trước để có thể nhận tiền.';
		}
		default:
			return reason.title;
	}
}

function checkText(c: Check): string {
	const detail = c.detail?.trim();
	if (c.check === 'virustotal') {
		const engines = detail?.match(/^(\d+)\s*\/\s*(\d+)\b/);
		if (engines) return `${engines[1]} trong ${engines[2]} công cụ trên VirusTotal đã đánh dấu ${c.kind === 'domain' ? 'tên miền' : 'URL'} này là đáng ngờ hoặc độc hại.`;
	}
	if (c.check === 'urlhaus' && detail?.startsWith('link phát tán mã độc'))
		return 'URLhaus ghi nhận URL này trong danh sách phát tán mã độc.';
	return detail ? `${CHECK_NAME[c.check]} · ${detail}` : `${CHECK_NAME[c.check]} đã đánh dấu ${c.target}.`;
}

export function evidenceMarks(id: string, context: string, reasons: Reason[], checks: Check[] = []): Mark[] {
	const marks: Mark[] = [];
	const hits = checks.filter(c => c.status === 'hit' && c.evidence_ids?.includes(id));
	for (const r of reasons) {
		for (const loc of r.where) {
			if (loc.evidence_id !== id) continue;
			const quote = loc.quote ?? '';
			const hit = hits.find(c => r.finding_id === 'INTEL_' + c.check.toUpperCase()
				&& (c.target === quote || (c.kind === 'domain' && quote.endsWith('.' + c.target))));
			const text = hit ? checkText(hit) : loc.note || ruleText(r, quote, context);
			marks.push({ quote, sev: r.severity, text });
		}
	}
	for (const c of hits) marks.push({ quote: c.target, sev: 'hit', text: checkText(c) });
	return marks.sort((a, b) => RANK[b.sev] - RANK[a.sev]);
}

export function distinctSignals(marks: Mark[]): Mark[] {
	const seen = new Set<string>();
	return [...marks].sort((a, b) => RANK[b.sev] - RANK[a.sev]).filter(m => {
		if (seen.has(m.text)) return false;
		seen.add(m.text);
		return true;
	});
}

const fold = (text: string) => Array.from(text, c => {
	if (c === 'đ' || c === 'Đ') return 'd';
	if (c.length > 1) return c;
	const folded = c.normalize('NFD')[0].toLowerCase();
	return folded.length === 1 ? folded : c;
}).join('');
const reEsc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const sameMarks = (a: Mark[] | undefined, b: Mark[] | undefined) =>
	a === b || (!!a && !!b && a.length === b.length && a.every((mark, i) => mark === b[i]));

export function segments(text: string, marks: Mark[]): { text: string; marks: Mark[] }[] {
	const folded = fold(text);
	const matches: Mark[][] = [];
	for (const mk of marks)
		for (const part of mk.quote.split(/\n|\[(?:left|right|center)\]/)) {
			const words = fold(part).trim().split(/\s+/);
			if (!words[0]) continue;
			for (const m of folded.matchAll(new RegExp(words.map(reEsc).join('\\s+'), 'g')))
				for (let i = m.index!; i < m.index! + m[0].length; i++) {
					const group = matches[i] ??= [];
					if (group.at(-1) !== mk) group.push(mk);
				}
		}
	const out = [];
	for (let i = 0; i < text.length; ) {
		const group = matches[i];
		let j = i + 1;
		while (j < text.length && sameMarks(group, matches[j])) j++;
		out.push({ text: text.slice(i, j), marks: group ?? [] });
		i = j;
	}
	return out;
}

export function chatLines(text: string | null): { side: string; content: string }[] {
	const rows = [];
	for (const line of (text || '').split('\n')) {
		const m = line.match(TAG);
		const content = m ? m[2] : line;
		if (content.trim()) rows.push({ side: m ? m[1] : 'plain', content });
	}
	return rows;
}
