'use client';

import { useEffect, useRef, useState } from 'react';
import { Icon, type IconName } from '@/components/icon';
import { useToast } from '@/components/toast';
import { Composer, productPhotos } from '@/features/composer/composer';
import { buildGraph, inputKind, type InputKind, type Run } from '@/features/pipeline/graph';
import { Pipeline } from '@/features/pipeline/pipeline';
import { VerdictCard } from '@/features/report/verdict-card';
import { Dock, Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { URLISH, VERDICT, cx, errorText } from '@/lib/format';
import {
	addEvidence, assess, deleteEvidence, extract, getCase, staticReportUrl, streamChat,
	type Assessment, type Attachment, type ChatEvent,
} from '@/shared/api/client';
import { takeHandoff } from './handoff';
import { Markdown } from './markdown';
import s from './thread.module.css';

const IMAGE = /\.(png|jpe?g|webp|gif|bmp|heic)$/i;
const AUDIO = /\.(mp3|wav|m4a|ogg|webm)$/i;
const STAGE: Record<string, string> = {
	extracting: 'Đang trích dữ kiện từ bằng chứng mới…',
	thinking: 'Đang suy nghĩ…',
	answering: 'Đang trả lời…',
};
const KIND_ICON: Record<InputKind, IconName> = { image: 'image', audio: 'microphone', url: 'link', text: 'chat-text', eml: 'envelope' };
const EXTRACTED = 'giá, cọc, cách trả, người bán';
const OFFLINE = 'Bật kết nối mạng để gửi lại';
const MAX_UPLOAD_CONCURRENCY = 3;

type Evidence = { name: string; kind: InputKind; id?: string };
type MeItem = { kind: 'me'; id: number; text?: string; evidence: Evidence[]; turn?: number };
type CheckItem = { kind: 'check'; id: number; run: Run; running: boolean; seconds: number | null; shown: boolean; restored: boolean };
type BotItem = { kind: 'bot'; id: number; text: string; ask?: string; turn?: number; status?: string; tools: string[]; error?: string; stopped?: boolean; done: boolean };
type Item = MeItem | CheckItem | BotItem;
type Upload = { label: Evidence; form: FormData };

const pause = (ms: number) => new Promise((r) => setTimeout(r, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : ms));
const nameOf = (att: Attachment) => (att.kind === 'text' && att.filename === 'pasted text' ? 'Đoạn chữ dán vào' : att.filename || att.artifact_id);
const blocksOf = (att?: Attachment) => att?.boxes?.length ?? (att?.text ? att.text.split('\n').filter((l) => l.trim()).length : 0);
const fileKind = (f: File): InputKind =>
	f.type.startsWith('image/') || IMAGE.test(f.name)
		? 'image'
		: f.type.startsWith('audio/') || AUDIO.test(f.name)
			? 'audio'
			: /\.(eml|msg)$/i.test(f.name)
				? 'eml'
				: 'text';

const secsKey = (id: string) => `sg:secs:${id}`;
function loadSecs(id: string) {
	try {
		const v = Number(localStorage.getItem(secsKey(id)));
		return v > 0 ? v : null;
	} catch {
		return null;
	}
}
function saveSecs(id: string, v: number) {
	try {
		localStorage.setItem(secsKey(id), String(v));
	} catch {}
}

function restoredRun(atts: Attachment[], a: Assessment): Run {
	return {
		inputs: atts.map((att, i) => ({ key: `r${i}`, kind: inputKind(att.kind), name: nameOf(att), phase: 'done', artifactId: att.artifact_id, blocks: blocksOf(att) })),
		extract: !a.facts_version
			? { phase: 'done', st: 'off', note: 'chưa trích dữ kiện' }
			: a.facts_stale
				? { phase: 'done', st: 'off', note: 'có bằng chứng mới chưa trích lại' }
				: { phase: 'done', st: 'ok', note: EXTRACTED },
		scoring: 'done',
		a,
	};
}

function upload(label: Evidence, key: 'file' | 'url' | 'text', value: string | File): Upload {
	const form = new FormData();
	form.append(key, value);
	if (value instanceof File && productPhotos.has(value)) form.append('product', 'true');
	return { label, form };
}

export function Thread({ caseId }: { caseId: string }) {
	const { status, reloadCases } = useShell();
	const toast = useToast();
	const [items, setItems] = useState<Item[] | null>(null);
	const [attachments, setAttachments] = useState<Attachment[]>([]);
	const [failed, setFailed] = useState('');
	const [busy, setBusy] = useState(false);
	const [speaking, setSpeaking] = useState<number | null>(null);
	const [editing, setEditing] = useState<{ id: number; text: string } | null>(null);
	const turns = useRef(0);
	const nextId = useRef(0);
	const abort = useRef<AbortController | null>(null);
	const waiters = useRef(new Map<number, () => void>());
	const stage = useRef<HTMLDivElement>(null);
	const end = useRef<HTMLDivElement>(null);
	const follow = useRef(true);
	const statusRef = useRef(status);
	statusRef.current = status;

	const newId = () => nextId.current++;
	const add = (item: Item) => setItems((list) => [...(list ?? []), item]);
	const patchCheck = (id: number, patch: Partial<CheckItem>) =>
		setItems((list) => list?.map((it) => (it.id === id && it.kind === 'check' ? { ...it, ...patch } : it)) ?? list);
	const patchBot = (id: number, fn: (b: BotItem) => Partial<BotItem>) =>
		setItems((list) => list?.map((it) => (it.id === id && it.kind === 'bot' ? { ...it, ...fn(it) } : it)) ?? list);
	const applyCase = (a: Assessment) =>
		setItems((list) => {
			const last = list?.findLast((it): it is CheckItem => it.kind === 'check');
			return last ? list!.map((it) => (it === last ? { ...last, run: { ...last.run, a, scoring: 'done', failed: undefined } } : it)) : list;
		});
	const reveal = (id: number) => {
		setItems((list) => list?.map((it) => (it.kind === 'check' ? { ...it, shown: it.id === id } : it)) ?? list);
		waiters.current.get(id)?.();
		waiters.current.delete(id);
	};

	useEffect(() => {
		let live = true;
		setItems(null);
		setFailed('');
		(async () => {
			const detail = await getCase(caseId);
			if (!live) return;
			const handoff = takeHandoff(caseId);
			if (handoff?.seeded) {
				const evidence = detail.attachments.map((att) => ({ name: nameOf(att), kind: inputKind(att.kind), id: att.id }));
				const ask = handoff.text && statusRef.current?.available ? handoff.text : '';
				const list: Item[] = [{ kind: 'me', id: newId(), text: ask || undefined, evidence, turn: ask ? 0 : undefined }];
				turns.current = ask ? 1 : 0;
				setAttachments(detail.attachments);
				setItems(list);
				void runSeeded(detail.attachments, ask || undefined);
				return;
			}
			const a = detail.attachments.length ? await assess(caseId) : null;
			if (!live) return;
			const list: Item[] = [];
			const messages = [...detail.messages];
			let turn = 0;
			let asked = '';
			if (detail.attachments.length) {
				const first = messages[0]?.role === 'user' ? messages.shift() : undefined;
				const evidence = detail.attachments.map((att) => ({ name: nameOf(att), kind: inputKind(att.kind), id: att.id }));
				list.push(first ? { kind: 'me', id: newId(), text: first.content, evidence, turn: turn++ } : { kind: 'me', id: newId(), evidence });
				if (first) asked = first.content;
				if (a) list.push({ kind: 'check', id: newId(), run: restoredRun(detail.attachments, a), running: false, seconds: loadSecs(caseId), shown: true, restored: true });
			}
			for (const m of messages)
				if (m.role === 'user') {
					asked = m.content;
					list.push({ kind: 'me', id: newId(), text: m.content, evidence: [], turn: turn++ });
				} else if (m.role === 'assistant' && m.content) list.push({ kind: 'bot', id: newId(), text: m.content, ask: asked, turn: turn - 1, tools: [], done: true });
			turns.current = turn;
			setAttachments(detail.attachments);
			setItems(list);
			if (handoff) void send(handoff.text, handoff.evidence, handoff.files);
		})().catch((e) => live && setFailed(errorText(e)));
		return () => {
			live = false;
		};
	}, [caseId]);

	useEffect(() => {
		const el = stage.current;
		if (!el) return;
		const onScroll = () => {
			follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
		};
		el.addEventListener('scroll', onScroll);
		return () => el.removeEventListener('scroll', onScroll);
	}, []);
	useEffect(() => {
		if (follow.current) end.current?.scrollIntoView({ block: 'end' });
	}, [items]);

	async function runExtractAndScore(cid: number, run: Run, t0: number, commit: () => void, settled: Promise<void>) {
		if (statusRef.current?.available) {
			run.extract = { phase: 'run' };
			commit();
			try {
				await extract(caseId);
				run.extract = { phase: 'done', st: 'ok', note: EXTRACTED };
			} catch (e) {
				run.extract = { phase: 'done', st: 'err', note: errorText(e) };
			}
		} else run.extract = { phase: 'done', st: 'off', note: 'trợ lý đang tắt' };
		commit();
		await pause(300);

		run.scoring = 'run';
		commit();
		try {
			run.a = await assess(caseId);
		} catch (e) {
			run.failed = errorText(e);
		}
		await pause(400);
		run.scoring = 'done';
		commit();
		const seconds = (performance.now() - t0) / 1000;
		saveSecs(caseId, seconds);
		patchCheck(cid, { running: false, seconds });
		await settled;
	}

	async function check(uploads: Upload[]) {
		const t0 = performance.now();
		const stamp = Date.now();
		const run: Run = {
			inputs: uploads.map((u, i) => ({ key: `n${stamp}-${i}`, kind: u.label.kind, name: u.label.name, phase: 'wait' })),
			extract: { phase: 'wait' },
			scoring: 'wait',
		};
		const cid = newId();
		const commit = () => patchCheck(cid, { run: { ...run, inputs: run.inputs.map((x) => ({ ...x })), extract: { ...run.extract } } });
		add({ kind: 'check', id: cid, run, running: true, seconds: null, shown: false, restored: false });
		const settled = new Promise<void>((resolve) => waiters.current.set(cid, resolve));

		let nextIdx = 0;
		await Promise.all(
			Array.from({ length: Math.min(MAX_UPLOAD_CONCURRENCY, uploads.length) }, async () => {
				while (nextIdx < uploads.length) {
					const i = nextIdx++;
					const u = uploads[i];
					const inp = run.inputs[i];
					inp.phase = 'run';
					commit();
					try {
						inp.artifactId = (await addEvidence(caseId, u.form)).artifact_id;
					} catch (e) {
						inp.error = errorText(e);
						toast(`Không thêm được ${u.label.name}: ${inp.error}`);
					} finally {
						inp.phase = 'done';
						commit();
					}
				}
			}),
		);
		const detail = await getCase(caseId).catch(() => null);
		if (detail) {
			setAttachments(detail.attachments);
			for (const inp of run.inputs) inp.blocks = blocksOf(detail.attachments.find((x) => x.artifact_id === inp.artifactId));
		}
		for (const inp of run.inputs) inp.phase = 'done';
		commit();
		await pause(300);

		await runExtractAndScore(cid, run, t0, commit, settled);
	}

	async function runSeeded(atts: Attachment[], message?: string) {
		setBusy(true);
		try {
			const t0 = performance.now();
			const run: Run = {
				inputs: atts.map((att, i) => ({
					key: `s${i}`,
					kind: inputKind(att.kind),
					name: nameOf(att),
					phase: 'done',
					artifactId: att.artifact_id,
					blocks: blocksOf(att),
				})),
				extract: { phase: 'wait' },
				scoring: 'wait',
			};
			const cid = newId();
			const commit = () => patchCheck(cid, { run: { ...run, inputs: run.inputs.map((x) => ({ ...x })), extract: { ...run.extract } } });
			add({ kind: 'check', id: cid, run, running: true, seconds: null, shown: false, restored: false });
			const settled = new Promise<void>((resolve) => waiters.current.set(cid, resolve));

			await runExtractAndScore(cid, run, t0, commit, settled);
			if (message && statusRef.current?.available) await chat(message);
		} finally {
			setBusy(false);
			reloadCases();
		}
	}

	async function chat(message: string, edit?: number) {
		const bid = newId();
		const turn = edit ?? turns.current;
		turns.current = turn + 1;
		add({ kind: 'bot', id: bid, text: '', ask: message, turn, status: STAGE.thinking, tools: [], done: false });
		const ctl = new AbortController();
		abort.current = ctl;
		let heard = false;
		const handle = (ev: ChatEvent) => {
			heard = true;
			if (ev.type === 'case') return applyCase(ev.assessment);
			if (ev.type === 'status') {
				const text = ev.stage === 'tool' ? `Đang dùng công cụ ${ev.name ?? ''}…` : ev.stage === 'extract_failed' ? `Trích dữ kiện thất bại: ${ev.detail ?? ''}` : STAGE[ev.stage];
				if (text) patchBot(bid, () => ({ status: text }));
				return;
			}
			if (ev.type === 'tool_result') return patchBot(bid, (b) => ({ tools: [...b.tools, ev.name] }));
			if (ev.type === 'token') return patchBot(bid, (b) => ({ text: b.text + ev.text, status: undefined }));
			if (ev.type === 'done') return patchBot(bid, (b) => ({ text: ev.content || b.text, status: undefined }));
			if (ev.type === 'error') patchBot(bid, () => ({ error: ev.error, status: undefined }));
		};
		try {
			await streamChat(caseId, message, handle, ctl.signal, edit);
		} catch (e) {
			if (!heard && !ctl.signal.aborted) turns.current = turn;
			patchBot(bid, () => (ctl.signal.aborted ? { stopped: true } : { error: errorText(e) }));
		} finally {
			abort.current = null;
			patchBot(bid, () => ({ done: true, status: undefined }));
		}
	}

	async function send(text: string, evidence: string, files: File[]) {
		const uploads = files.map((f) => upload({ name: f.name, kind: fileKind(f) }, 'file', f));
		let message = text;
		if (text && URLISH.test(text)) {
			evidence = [evidence, text].filter(Boolean).join('\n');
			message = '';
		}
		const lines = evidence.split('\n').map((l) => l.trim()).filter(Boolean);
		if (lines.length && lines.every((l) => URLISH.test(l))) for (const l of lines) uploads.push(upload({ name: l, kind: 'url' }, 'url', l));
		else if (lines.length) uploads.push(upload({ name: 'Đoạn chữ dán vào', kind: 'text' }, 'text', evidence));
		if (!statusRef.current?.available) message = '';
		const bubble = message || undefined;
		if (!message && uploads.length && statusRef.current?.available) message = 'Đánh giá giúp tôi giao dịch này dựa trên các bằng chứng vừa gửi.';
		follow.current = true;
		add({ kind: 'me', id: newId(), text: bubble, evidence: uploads.map((u) => u.label), turn: message ? turns.current : undefined });
		setBusy(true);
		try {
			if (uploads.length) await check(uploads);
			if (message) await chat(message);
		} finally {
			setBusy(false);
			reloadCases();
		}
	}

	async function resend(turn: number, text: string) {
		if (typeof speechSynthesis !== 'undefined') speechSynthesis.cancel();
		setSpeaking(null);
		setEditing(null);
		follow.current = true;
		setItems((list) =>
			(list ?? []).flatMap((x): Item[] => {
				if (x.kind === 'bot' && x.turn != null && x.turn >= turn) return [];
				if (x.kind !== 'me' || x.turn == null || x.turn < turn) return [x];
				if (x.turn === turn) return [{ ...x, text }];
				return x.evidence.length ? [{ ...x, text: undefined, turn: undefined }] : [];
			}),
		);
		setBusy(true);
		try {
			await chat(text, turn);
		} finally {
			setBusy(false);
			reloadCases();
		}
	}

	async function rescore(id: number, run: Run) {
		try {
			patchCheck(id, { run: { ...run, a: await assess(caseId), failed: undefined }, shown: true });
		} catch (e) {
			toast(errorText(e));
		}
	}

	async function removeEvidence(attId: string, name: string) {
		try {
			await deleteEvidence(caseId, attId);
			const detail = await getCase(caseId);
			const a = detail.attachments.length ? await assess(caseId) : null;
			setAttachments(detail.attachments);
			setItems((list) => {
				const next = (list ?? []).map((it) => (it.kind === 'me' ? { ...it, evidence: it.evidence.filter((ev) => ev.id !== attId) } : it));
				const last = next.findLast((it): it is CheckItem => it.kind === 'check');
				if (!last) return next;
				if (!a) return next.filter((it) => it.kind !== 'check');
				return next.map((it) => (it === last ? { ...last, run: restoredRun(detail.attachments, a), shown: true } : it));
			});
			toast(`Đã xoá ${name}.`, true);
		} catch (e) {
			toast(errorText(e));
		}
	}

	useEffect(() => () => void (typeof speechSynthesis !== 'undefined' && speechSynthesis.cancel()), []);

	function speak(id: number, text: string) {
		speechSynthesis.cancel();
		if (speaking === id) return setSpeaking(null);
		const u = new SpeechSynthesisUtterance(text.replace(/[*#`|>]/g, ''));
		u.lang = 'vi-VN';
		u.onend = u.onerror = () => setSpeaking((v) => (v === id ? null : v));
		setSpeaking(id);
		speechSynthesis.speak(u);
	}

	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast('Đã sao chép.', true);
		} catch {
			toast('Không sao chép được.');
		}
	}

	if (failed)
		return (
			<>
				<Header />
				<Stage>
					<div className={s.thread}>
						<div className={s.errbox}>
							<b>Không mở được vụ này</b>
							<span>{failed}</span>
						</div>
					</div>
				</Stage>
				<Foot />
			</>
		);

	const verdict = items?.findLast((it): it is CheckItem => it.kind === 'check' && it.shown && !!it.run.a)?.run.a;
	const v = verdict ? VERDICT[verdict.verdict] : undefined;

	const lastBot = items?.findLast((x) => x.kind === 'bot')?.id;
	const offline = !status?.available;

	return (
		<>
			<Header pill={v && <span className={`pill s-${v.sev}`}>{v.label}</span>} exportHref={verdict ? staticReportUrl(caseId) : undefined} />
			<Stage ref={stage}>
				<div className={s.thread} aria-live="polite">
					{items?.map((it) => {
						if (it.kind === 'me')
							return (
								<div key={it.id} className={cx(s.me, editing?.id === it.id && s.wide)}>
									{it.evidence.map((ev, i) => (
										<div key={ev.id ?? i} className={s.att}>
											<span className={cx(s.attIc, ev.kind === 'image' && s.image)}>
												<Icon name={KIND_ICON[ev.kind]} />
											</span>
											<span className={s.attName}>{ev.name}</span>
											{ev.id && (
												<button className={s.attX} type="button" aria-label={`Xoá bằng chứng ${ev.name}`} title="Xoá bằng chứng" disabled={busy} onClick={() => removeEvidence(ev.id!, ev.name)}>
													<Icon name="x" />
												</button>
											)}
										</div>
									))}
									{editing?.id === it.id ? (
										<form
											className={s.edit}
											onSubmit={(e) => {
												e.preventDefault();
												if (editing.text.trim()) void resend(it.turn!, editing.text.trim());
											}}
										>
											<textarea
												autoFocus
												aria-label="Sửa tin nhắn"
												value={editing.text}
												rows={Math.min(8, editing.text.split('\n').length + 1)}
												onChange={(e) => setEditing({ id: it.id, text: e.target.value })}
												onKeyDown={(e) => {
													if (e.key === 'Escape') setEditing(null);
													if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
														e.preventDefault();
														e.currentTarget.form?.requestSubmit();
													}
												}}
											/>
											<div>
												<button className="btn" type="button" onClick={() => setEditing(null)}>
													Huỷ
												</button>
												<button className="btn primary" type="submit" disabled={!editing.text.trim()}>
													Gửi
												</button>
											</div>
										</form>
									) : (
										it.text && <p>{it.text}</p>
									)}
									{it.text && it.turn != null && editing?.id !== it.id && (
										<div className={cx(s.acts, s.meActs)}>
											<button type="button" aria-label="Sao chép" title="Sao chép" onClick={() => copy(it.text!)}>
												<Icon name="copy" />
											</button>
											<button type="button" aria-label="Sửa" title={offline ? OFFLINE : 'Sửa'} disabled={busy || offline} onClick={() => setEditing({ id: it.id, text: it.text! })}>
												<Icon name="pencil-simple" />
											</button>
										</div>
									)}
								</div>
							);
						if (it.kind === 'check')
							return (
								<div key={it.id} className={s.check}>
									<Pipeline nodes={buildGraph(it.run)} running={it.running} seconds={it.seconds} startFolded={it.restored} onSettled={() => reveal(it.id)} />
									{it.shown && it.run.a && (
										<div className={s.reveal}>
											<VerdictCard caseId={caseId} a={it.run.a} attachments={attachments} />
										</div>
									)}
									{!it.running && !it.run.a && it.run.failed && (
										<div className={s.errbox}>
											<b>Chưa chấm được vụ này</b>
											<span>{it.run.failed}</span>
											<button className="btn" type="button" onClick={() => rescore(it.id, it.run)}>
												Thử lại
											</button>
										</div>
									)}
								</div>
							);
						return (
							<div key={it.id} className={s.bot}>
								{it.tools.length > 0 && (
									<div className={s.tools}>
										{it.tools.map((t, i) => (
											<span key={i}>
												Đã dùng công cụ <b>{t}</b>
											</span>
										))}
									</div>
								)}
								{it.text && <Markdown text={it.text} />}
								{it.status && (
									<div className={s.status}>
										<span className={s.typing} />
										{it.status}
									</div>
								)}
								{it.stopped && <div className={s.status}>Đã dừng.</div>}
								{it.error && (
									<div className={s.errbox}>
										<b>Trợ lý gặp lỗi</b>
										<span>{it.error}</span>
										{it.ask && (
											<button className="btn" type="button" disabled={busy} onClick={() => resend(it.turn!, it.ask!)}>
												Thử lại
											</button>
										)}
									</div>
								)}
								{it.done && it.text && (
									<div className={s.acts}>
										<button type="button" aria-label="Sao chép" title="Sao chép" onClick={() => copy(it.text)}>
											<Icon name="copy" />
										</button>
										{typeof speechSynthesis !== 'undefined' && (
											<button type="button" aria-label={speaking === it.id ? 'Dừng đọc' : 'Đọc to'} title={speaking === it.id ? 'Dừng đọc' : 'Đọc to'} aria-pressed={speaking === it.id} onClick={() => speak(it.id, it.text)}>
												<Icon name={speaking === it.id ? 'stop-fill' : 'speaker-high'} />
											</button>
										)}
										{it.ask && it.turn != null && it.id === lastBot && (
											<button type="button" aria-label="Hỏi lại" title={offline ? OFFLINE : 'Hỏi lại'} disabled={busy || offline} onClick={() => resend(it.turn!, it.ask!)}>
												<Icon name="arrows-clockwise" />
											</button>
										)}
									</div>
								)}
							</div>
						);
					})}
					<div ref={end} />
				</div>
			</Stage>
			<Dock>
				<Composer
					busy={busy}
					onStop={() => abort.current?.abort()}
					onSend={(text, evidence, files) => void send(text, evidence, files)}
					placeholder={status && !status.available ? 'Trợ lý đang tắt: chỉ thêm được bằng chứng ở hàng trên' : 'Hỏi về vụ này…'}
				/>
			</Dock>
			<Foot />
		</>
	);
}
