export type Inline = { t: 'text' | 'b' | 'i' | 'code' | 'br'; v: string };
export type Item = { text: Inline[]; sub: Inline[][] };
export type Block =
	| { t: 'p'; lines: Inline[][] }
	| { t: 'h'; level: number; text: Inline[] }
	| { t: 'ul' | 'ol'; start: number; items: Item[] }
	| { t: 'code'; text: string }
	| { t: 'table'; head: Inline[][]; rows: Inline[][][] }
	| { t: 'hr' };

const INLINE = /\*\*(.+?)\*\*|__(.+?)__|`([^`]+)`|\*(\S(?:.*?\S)?)\*|\[([^\]]+)\]\(([^)\s]+)\)|(<br\s*\/?>)/gi;
const FENCE = /^\s*```/;
const H = /^\s{0,3}(\*\*)?(#{1,6})\s+(.*?)\s*#*\s*\1\s*$/;
const HR = /^\s*([-*_])(\s*\1){2,}\s*$/;
const UL = /^(\s*)[-*+]\s+(.*)$/;
const OL = /^(\s*)(\d+)[.)]\s+(.*)$/;
const ROW = /^\s*\|.*\|\s*$/;
const SEP = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;

// Older case replies wrapped the agent's own reasons and quotes in a fixed report.
export function savedReply(content: string): string {
	const header = '### Lý do\n\n| Nhận định | Trích từ bằng chứng |\n|---|---|\n';
	if (content.startsWith(header)) {
		const table = content.slice(header.length).split('\n\n', 1)[0];
		const rows = table.split('\n').map((row) => /^\| (.*?) \| «(.*)» \|$/.exec(row));
		if (rows.every((row) => row !== null)) {
			return rows.map((row) => `${row[1]} «${row[2]}»`.replaceAll('\\|', '|')).join('\n\n');
		}
	}
	if (content.startsWith('### Lý do\n\nChưa có lý do nào trích được nguyên văn từ bằng chứng, nên SafeGuard chưa thể kết luận chắc chắn.') ||
		content === 'Bộ điều tra AI đang lỗi nên chưa có kết luận. Bạn thử hỏi lại sau ít phút.') return '';
	return content;
}

export function inline(s: string): Inline[] {
	const out: Inline[] = [];
	let last = 0;
	for (const m of s.matchAll(INLINE)) {
		if (m.index > last) out.push({ t: 'text', v: s.slice(last, m.index) });
		if (m[1] ?? m[2]) out.push({ t: 'b', v: m[1] ?? m[2] });
		else if (m[3]) out.push({ t: 'code', v: m[3] });
		else if (m[4]) out.push({ t: 'i', v: m[4] });
		else if (m[7]) out.push({ t: 'br', v: '' });
		else if (/^[a-f\d]{16}$/i.test(m[5])) out.push({ t: 'text', v: m[0] });
		else out.push({ t: 'text', v: `${m[5]} (${m[6]})` });
		last = m.index + m[0].length;
	}
	if (last < s.length) out.push({ t: 'text', v: s.slice(last) });
	return out;
}

const cells = (l: string) =>
	l
		.trim()
		.replace(/^\||\|$/g, '')
		.split('|')
		.map((c) => inline(c.trim()));
const bullet = (l: string) => {
	const u = UL.exec(l);
	if (u && !HR.test(l)) return { indent: u[1].length, ol: false, n: 1, text: u[2] };
	const o = OL.exec(l);
	return o ? { indent: o[1].length, ol: true, n: Number(o[2]), text: o[3] } : null;
};
const startsBlock = (l: string, next = '') => FENCE.test(l) || H.test(l) || HR.test(l) || !!bullet(l) || (ROW.test(l) && SEP.test(next));

export function parse(src: string): Block[] {
	const lines = src.replace(/\r\n?/g, '\n').split('\n');
	const out: Block[] = [];
	let i = 0;
	while (i < lines.length) {
		const l = lines[i];
		if (!l.trim()) {
			i++;
			continue;
		}
		if (FENCE.test(l)) {
			const body: string[] = [];
			for (i++; i < lines.length && !FENCE.test(lines[i]); i++) body.push(lines[i]);
			i++;
			out.push({ t: 'code', text: body.join('\n') });
			continue;
		}
		const h = H.exec(l);
		if (h) {
			out.push({ t: 'h', level: h[2].length, text: inline(h[3]) });
			i++;
			continue;
		}
		if (HR.test(l)) {
			out.push({ t: 'hr' });
			i++;
			continue;
		}
		if (ROW.test(l) && SEP.test(lines[i + 1] ?? '')) {
			const head = cells(l);
			const rows: Inline[][][] = [];
			for (i += 2; i < lines.length && ROW.test(lines[i]); i++) rows.push(cells(lines[i]));
			out.push({ t: 'table', head, rows });
			continue;
		}
		const first = bullet(l);
		if (first) {
			const items: Item[] = [];
			for (; i < lines.length && lines[i].trim(); i++) {
				const b = bullet(lines[i]);
				const last = items[items.length - 1];
				if (b && (b.indent <= first.indent || !last)) {
					if (b.ol !== first.ol) break;
					items.push({ text: inline(b.text), sub: [] });
				} else if (b) last.sub.push(inline(b.text));
				else if (last.sub.length) last.sub[last.sub.length - 1].push({ t: 'text', v: ` ${lines[i].trim()}` });
				else last.text.push({ t: 'text', v: ` ${lines[i].trim()}` });
			}
			out.push({ t: first.ol ? 'ol' : 'ul', start: first.n, items });
			continue;
		}
		const para: Inline[][] = [];
		for (; i < lines.length && lines[i].trim() && (!para.length || !startsBlock(lines[i], lines[i + 1])); i++)
			para.push(inline(lines[i].replace(/^\s*>\s?/, '')));
		out.push({ t: 'p', lines: para });
	}
	return out;
}
