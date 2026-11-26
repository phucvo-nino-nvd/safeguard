'use client';

// The assistant reads the code-computed verdict and explains it; it never scores. Chat streams over
// SSE; a "case" event means it extracted new facts, so the report behind the pane refreshes.
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useToast } from '@/components/toast';
import { errorText } from '@/lib/format';
import { streamChat, type Assessment, type AssistantStatus, type CaseDetail, type ChatEvent } from '@/shared/api/client';
import s from './assistant-pane.module.css';

const SUGGESTIONS = ['Vì sao vụ này bị chấm như vậy?', 'Nên làm gì tiếp?', 'Còn thiếu bằng chứng gì?'];
const STAGE: Record<string, string> = {
	extracting: 'đang trích xuất dữ kiện từ bằng chứng mới…',
	thinking: 'đang suy nghĩ…',
	answering: 'đang trả lời…',
};

type Msg = { id: number; role: 'user' | 'assistant' | 'event'; text: string };
type Props = {
	open: boolean;
	caseId: string;
	status: AssistantStatus;
	detail: CaseDetail;
	onClose: () => void;
	onCase: (next: Assessment) => void;
};

export function AssistantPane({ open, caseId, status, detail, onClose, onCase }: Props) {
	const toast = useToast();
	const nextId = useRef(0);
	const msgsRef = useRef<HTMLDivElement>(null);
	const [msgs, setMsgs] = useState<Msg[]>(() => {
		const history = detail.messages.filter((m) => m.role === 'user' || m.role === 'assistant');
		const intro = !status.available
			? 'Trợ lý đang tắt hoặc chưa kết nối được mô hình.'
			: history.length
				? null
				: 'Trợ lý đọc kết luận do code tính và giải thích lại — nó không tự chấm điểm.';
		return [...history.map((m) => ({ id: nextId.current++, role: m.role as Msg['role'], text: m.content })),
			...(intro ? [{ id: nextId.current++, role: 'event' as const, text: intro }] : [])];
	});
	const [q, setQ] = useState('');
	const [busy, setBusy] = useState(false);
	const off = !status.available;

	useEffect(() => {
		msgsRef.current?.scrollTo({ top: msgsRef.current.scrollHeight });
	}, [msgs]);

	const push = (role: Msg['role'], text: string) => {
		const id = nextId.current++;
		setMsgs((m) => [...m, { id, role, text }]);
		return id;
	};
	const edit = (id: number, text: (prev: string) => string) => setMsgs((m) => m.map((x) => (x.id === id ? { ...x, text: text(x.text) } : x)));

	async function send(e: React.FormEvent) {
		e.preventDefault();
		const message = q.trim();
		if (!message || busy) return;
		setQ('');
		setBusy(true);
		push('user', message);
		let statusId: number | null = null;
		let outId: number | null = null;
		const handle = (ev: ChatEvent) => {
			if (ev.type === 'case') return onCase(ev.assessment);
			if (ev.type === 'status') {
				const text = ev.stage === 'tool' ? `đang dùng công cụ ${ev.name}…` : ev.stage === 'extract_failed' ? `trích xuất thất bại: ${ev.detail || ''}` : STAGE[ev.stage];
				if (text) {
					statusId ??= push('event', '');
					edit(statusId, () => text);
				}
				return;
			}
			if (ev.type === 'tool_result') return void push('event', `kết quả ${ev.name}: ${JSON.stringify(ev.result).slice(0, 240)}`);
			if (ev.type === 'token') {
				outId ??= push('assistant', '');
				edit(outId, (t) => t + ev.text);
				return;
			}
			if (ev.type === 'done') {
				outId ??= push('assistant', '');
				if (ev.content) edit(outId, () => ev.content!);
				return;
			}
			if (ev.type === 'error') {
				push('event', `lỗi: ${ev.error}`);
				toast(`Trợ lý lỗi: ${ev.error}`);
			}
		};
		try {
			await streamChat(caseId, message, handle);
		} catch (err) {
			toast(errorText(err));
		} finally {
			if (statusId !== null) {
				const done = statusId;
				setMsgs((m) => m.filter((x) => x.id !== done));
			}
			setBusy(false);
		}
	}

	return (
		<aside className={`${s.pane} ${open ? s.open : ''}`} aria-label="Trợ lý" aria-hidden={!open}>
			<div className={s.head}>
				<b>Trợ lý</b>
				<span>{detail.session.title}</span>
				<button className={s.close} type="button" aria-label="Đóng trợ lý" onClick={onClose}>
					✕
				</button>
			</div>
			<div className={s.msgs} ref={msgsRef} aria-live="polite">
				{msgs.map((m) => (
					<div key={m.id} className={`${s.msg} ${s[m.role]}`}>
						{m.text}
					</div>
				))}
			</div>
			<div className={s.sug}>
				{SUGGESTIONS.map((t) => (
					<button key={t} type="button" disabled={off} onClick={() => setQ(t)}>
						{t}
					</button>
				))}
			</div>
			<form className={s.form} onSubmit={send}>
				<input type="text" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Hỏi về vụ này…" aria-label="Tin nhắn" disabled={off} />
				<button className="btn" type="submit" disabled={off || busy}>
					Gửi
				</button>
			</form>
			{off && (
				<p className={`note ${s.off}`}>
					<Link href="/settings">Bật trợ lý trong Cài đặt →</Link>
				</p>
			)}
		</aside>
	);
}
