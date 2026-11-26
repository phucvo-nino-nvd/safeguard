'use client';

// Progress screen (TUI). It only shows what really runs: evidence was ingested on upload, then
// /extract (when the assistant is on), then /assess — which scores everything in one call, so the
// detector and rule rows resolve together from its answer. The score exists only at the very end.
import { useEffect, useRef, useState } from 'react';
import { KIND, NOT_CHECKED, VERDICT, errorText } from '@/lib/format';
import { assess, extract, type Attachment } from '@/shared/api/client';
import s from './progress.module.css';

const CELLS = 6;
const IDLE: Row = { state: '', status: 'chờ', note: '', cells: 0 };

type State = '' | 'run' | 'done' | 'hit' | 'clear' | 'dim' | 'warn' | 'err';
type Row = { state: State; status: string; note: string; cells: number };

const pause = (ms: number) => new Promise((r) => setTimeout(r, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : ms));

type Props = { caseId: string; title: string; items: Attachment[]; assistantOn: boolean; onDone: () => void; onBack: () => void };

export function Progress({ caseId, title, items, assistantOn, onDone, onBack }: Props) {
	const [rows, setRows] = useState<Record<string, Row>>({});
	const [sel, setSel] = useState('');
	const [frame, setFrame] = useState(0);
	const [elapsed, setElapsed] = useState(0);
	const [ticking, setTicking] = useState(true);
	const [failed, setFailed] = useState('');
	const started = useRef(false);
	const live = useRef(true);

	useEffect(() => {
		if (!ticking) return;
		const t0 = performance.now();
		const id = setInterval(() => {
			setFrame((f) => f + 1);
			setElapsed(performance.now() - t0);
		}, 110);
		return () => clearInterval(id);
	}, [ticking]);

	useEffect(() => {
		live.current = true;
		if (!started.current) {
			started.current = true; // StrictMode mounts twice in dev: run the check once
			void run();
		}
		return () => {
			live.current = false;
		};
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, []);

	function set(key: string, state: State, status: string, note = '', cells = CELLS) {
		if (!live.current) return;
		setRows((r) => ({ ...r, [key]: { state, status, note, cells } }));
		if (state === 'run' || key === 'out') setSel(key);
	}

	async function run() {
		try {
			items.forEach((att, i) => set(`ev${i}`, 'done', 'xong', att.filename || att.artifact_id));
			await pause(400);

			if (assistantOn) {
				set('ext', 'run', 'đang đọc');
				try {
					await extract(caseId);
					set('ext', 'done', 'xong', 'giá, tiền cọc, cách thanh toán, người bán');
				} catch (e) {
					set('ext', 'err', 'lỗi', errorText(e));
				}
			} else set('ext', 'dim', 'bỏ qua', 'trợ lý đang tắt — chưa đọc giá, tiền cọc, cách thanh toán');

			set('det', 'run', 'đang dò');
			set('rules', 'run', 'đang so');
			set('out', 'run', 'đang tính');
			const a = await assess(caseId);
			const isTxn = (r: { finding_id: string }) => r.finding_id.startsWith('TXN_');
			const hits = (key: string, list: { title: string }[], none: string) =>
				list.length
					? set(key, 'hit', `${list.length} dấu hiệu`, list.slice(0, 3).map((x) => x.title).join(' · '))
					: set(key, 'clear', 'không thấy', none);

			await pause(300);
			hits('det', a.reasons.filter((r) => !isTxn(r)), 'không thấy trong từng bằng chứng — không có nghĩa là an toàn');
			await pause(300);
			if (a.facts_version) hits('rules', a.reasons.filter(isTxn), 'không thấy dấu hiệu lừa cọc trong dữ kiện');
			else set('rules', 'dim', 'chưa so', 'chưa có dữ kiện giao dịch để so');
			await pause(300);
			set('ver', 'dim', 'chưa kiểm tra', `${a.not_checked.map((c) => NOT_CHECKED[c]?.short ?? c).join(', ')} chưa được tra`);
			await pause(400);
			const v = VERDICT[a.verdict];
			set('out', a.verdict === 'low_risk' ? 'done' : a.verdict === 'verification_required' ? 'warn' : 'hit',
				`${Math.round(a.score)} / 100`, `${v?.label ?? a.verdict}: ${a.summary}`, Math.round((a.score / 100) * CELLS));
			setTicking(false);
			await pause(1100);
			if (live.current) onDone();
		} catch (e) {
			setTicking(false);
			if (live.current) setFailed(errorText(e));
		}
	}

	const layout: ({ group: string } | { key: string; gl: string; name: string })[] = [
		{ group: '1 · nhận bằng chứng' },
		...items.map((att, i) => ({ key: `ev${i}`, gl: i === items.length - 1 ? '└─' : '├─', name: KIND[att.kind ?? '']?.row ?? 'Bằng chứng' })),
		{ group: '2 · phân tích' },
		{ key: 'ext', gl: '├─', name: 'Đọc dữ kiện' },
		{ key: 'det', gl: '├─', name: 'Dò dấu hiệu' },
		{ key: 'rules', gl: '├─', name: 'Luật giao dịch' },
		{ key: 'ver', gl: '└─', name: 'Kiểm chứng ngoài' },
		{ group: '3 · kết luận' },
		{ key: 'out', gl: '└─', name: 'Kết luận' },
	];

	const bar = (r: Row) => {
		if (r.state === 'dim') return ['·'.repeat(CELLS), ''];
		const n = r.state === 'run' ? frame % (CELLS + 1) : r.state ? r.cells : 0;
		return ['■'.repeat(n), '□'.repeat(CELLS - n)];
	};

	return (
		<div className={s.tui} role="log" aria-label="Tiến trình kiểm tra">
			<div className={s.head}>
				<span>
					<b>❯ kiểm tra</b> · {title} · {items.length} bằng chứng
				</span>
				<span>{(elapsed / 1000).toFixed(1)}s</span>
			</div>
			{layout.map((item) => {
				if ('group' in item)
					return (
						<div key={item.group} className={s.group}>
							── {item.group}
						</div>
					);
				const r = rows[item.key] ?? IDLE;
				const [f, e] = bar(r);
				const cls = [s.row, r.state && s.on, r.state && s[r.state], sel === item.key && s.sel].filter(Boolean).join(' ');
				return (
					<div key={item.key} className={cls}>
						<span className={s.cur} />
						<span className={s.gl}>{item.gl}</span>
						<span>{item.name}</span>
						<span className={s.bar}>
							{f}
							<span className={s.e}>{e}</span>
						</span>
						<span className={s.st}>{r.status}</span>
						<span className={s.nt}>{r.note}</span>
					</div>
				);
			})}
			{failed && (
				<>
					<div className={`${s.group} ${s.err}`}>── dừng: {failed}</div>
					<button className={`btn ghost ${s.back}`} type="button" onClick={onBack}>
						Quay lại
					</button>
				</>
			)}
		</div>
	);
}
