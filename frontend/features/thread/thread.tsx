'use client';

import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { Art, type InputIcon } from '@/features/pipeline/logo';
import { useToast } from '@/components/toast';
import { Composer, productPhotos } from '@/features/composer/composer';
import { EvidenceMap } from '@/features/report/evidence-map';
import { Dock, Header, Stage, useShell } from '@/features/shell/shell';
import { URLISH, cx, errorText } from '@/lib/format';
import {
	addEvidence, assess, assessStream, deleteEvidence, evidenceFileUrl, extract, getCase, loadCase, peekAssessError, peekCase, streamChat,
	type Assessment, type Attachment, type CaseDetail, type ChatEvent,
} from '@/shared/api/client';
import { peekHandoff, takeHandoff } from './handoff';
import { Markdown } from './markdown';
import { citationSources, copyWithCitations } from './citations';
import { ActivityLog } from './activity-log';
import { recordActivity, savedActivity, type Activity, type Outcome, type Recorder } from './activity';
import { savedReply } from './md';
import s from './thread.module.css';

const IMAGE = /\.(png|jpe?g|webp|gif|bmp|heic)$/i;
const AUDIO = /\.(mp3|wav|m4a|ogg|webm)$/i;
const OFFLINE = 'Trợ lý đang tắt hoặc thiếu API key';
const MAX_UPLOAD_CONCURRENCY = 3;

type InputKind = 'image' | 'audio' | 'url' | 'text' | 'eml';
const INPUT_ICON: Record<InputKind, InputIcon> = { image: 'image', audio: 'microphone', url: 'link', text: 'chat-text', eml: 'envelope' };
const inputKind = (kind: string | null): InputKind => (kind === 'image' || kind === 'audio' || kind === 'url' || kind === 'eml' ? kind : 'text');
const INPUT_LABEL: Record<InputKind, string> = { image: 'ảnh', audio: 'âm thanh', url: 'URL', text: 'văn bản', eml: 'email' };

type Run = {
	extract: { phase: 'wait' | 'run' | 'done'; st?: 'ok' | 'off' | 'err'; note?: string };
	a?: Assessment;
	failed?: string;
	missed?: string[];
};
type Evidence = { name: string; kind: InputKind; id?: string };
type MeItem = { kind: 'me'; id: number; text?: string; evidence: Evidence[]; turn?: number };
type CheckItem = { kind: 'check'; id: number; run: Run; running: boolean; stopped?: boolean };
type BotItem = { kind: 'bot'; id: number; text: string; ask?: string; turn?: number; error?: string; stopped?: boolean; done: boolean };
type ActivityItem = { kind: 'activity'; id: number; turn?: number; activity: Activity };
type Item = MeItem | CheckItem | BotItem | ActivityItem;
type Upload = { label: Evidence; form: FormData };

const isAbort = (e: unknown) => e instanceof DOMException && e.name === 'AbortError';
const snapshotRun = (run: Run): Run => ({ ...run, extract: { ...run.extract } });
const nameOf = (att: Attachment) => (att.kind === 'text' && att.filename === 'pasted text' ? 'Đoạn chữ dán vào' : att.filename || att.artifact_id);
const fileKind = (f: File): InputKind =>
	f.type.startsWith('image/') || IMAGE.test(f.name)
		? 'image'
		: f.type.startsWith('audio/') || AUDIO.test(f.name)
			? 'audio'
			: /\.(eml|msg)$/i.test(f.name)
				? 'eml'
				: 'text';

function restoredRun(a: Assessment): Run {
	return { extract: { phase: 'done', st: 'ok' }, a };
}

function upload(label: Evidence, key: 'file' | 'url' | 'text', value: string | File): Upload {
	const form = new FormData();
	form.append(key, value);
	if (value instanceof File && productPhotos.has(value)) form.append('product', 'true');
	return { label, form };
}

function prepareInput(text: string, evidence: string, files: File[]) {
	const uploads = files.map(f => upload({ name: f.name, kind: fileKind(f) }, 'file', f));
	let message = text;
	if (text && URLISH.test(text)) {
		evidence = [evidence, text].filter(Boolean).join('\n');
		message = '';
	} else if (text) {
		const links = (text.match(/https?:\/\/\S+/gi) ?? []).map(l => l.replace(/[),.;!?]+$/, ''));
		for (const l of new Set(links)) uploads.push(upload({ name: l, kind: 'url' }, 'url', l));
		if (links.length) message = text.replace(/https?:\/\/\S+/gi, '').trim();
	}
	const lines = evidence.split('\n').map(l => l.trim()).filter(Boolean);
	if (lines.length && lines.every(l => URLISH.test(l))) {
		for (const l of lines) uploads.push(upload({ name: l, kind: 'url' }, 'url', l));
	} else if (lines.length) {
		uploads.push(upload({ name: 'Đoạn chữ dán vào', kind: 'text' }, 'text', evidence));
	}
	return { message, uploads };
}

export function Thread({ caseId }: { caseId: string }) {
	const { status, reloadCases } = useShell();
	const toast = useToast();
	const [items, setItems] = useState<Item[] | null>(() => {
		const pending = peekHandoff(caseId);
		if (!pending) return null;
		const { message, uploads } = prepareInput(pending.text, pending.evidence, pending.files);
		return [
			{ kind: 'me', id: 0, text: message, evidence: uploads.map(u => u.label) },
			{ kind: 'activity', id: 1, activity: { steps: [] } },
		];
	});
	const [attachments, setAttachments] = useState<Attachment[]>([]);
	const sources = useMemo(() => citationSources(attachments, (id, format) => evidenceFileUrl(caseId, id, format)), [attachments, caseId]);
	const [failed, setFailed] = useState('');
	const [assessErr, setAssessErr] = useState('');
	const mutated = useRef(false);
	const [loadKey, setLoadKey] = useState(0);
	const [busy, setBusy] = useState(false);
	const [editing, setEditing] = useState<{ id: number; text: string } | null>(null);
	const turns = useRef(0);
	const nextId = useRef(0);
	const abort = useRef<AbortController | null>(null);
	const ready = useRef<Promise<unknown>>(Promise.resolve());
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

	function startActivity(turn?: number, before?: number) {
		const id = newId();
		const item: ActivityItem = { kind: 'activity', id, turn, activity: { steps: [] } };
		setItems(list => {
			const existing = list ?? [];
			const at = existing.findIndex(i => i.id === before);
			return at < 0 ? [...existing, item] : [...existing.slice(0, at), item, ...existing.slice(at)];
		});
		return recordActivity(caseId, activity => setItems(list =>
			list?.map(it => it.id === id && it.kind === 'activity' ? { ...it, activity } : it) ?? list));
	}

	useEffect(() => {
		let live = true;
		const ctl = new AbortController();
		mutated.current = false;
		const handoff = peekHandoff(caseId);
		const hit = handoff ? undefined : peekCase(caseId);
		const show = ([detail, assessed]: [CaseDetail, Assessment | null]) => {
			const a = detail.attachments.length > 0 ? assessed : null;
			const list: Item[] = [];
			const messages = [...detail.messages];
			let turn = 0;
			let asked = '';
			const restoreActivity = (id?: number) => {
				const activity = savedActivity(caseId, id);
				if (activity) list.push({ kind: 'activity', id: newId(), turn: turn - 1, activity });
			};
			if (detail.attachments.length) {
				const first = messages[0]?.role === 'user' ? messages.shift() : undefined;
				const evidence = detail.attachments.map((att) => ({ name: nameOf(att), kind: inputKind(att.kind), id: att.id }));
				list.push(first ? { kind: 'me', id: newId(), text: first.content, evidence, turn: turn++ } : { kind: 'me', id: newId(), evidence });
				if (first) {
					asked = first.content;
					restoreActivity(first.id);
				}
				if (a) list.push({ kind: 'check', id: newId(), run: restoredRun(a), running: false });
			}
			for (const m of messages)
				if (m.role === 'user') {
					asked = m.content;
					list.push({ kind: 'me', id: newId(), text: m.content, evidence: [], turn: turn++ });
					restoreActivity(m.id);
				} else if (m.role === 'assistant' && m.content && !m.tool_calls?.length) {
					const text = savedReply(m.content);
					list.push({ kind: 'bot', id: newId(), text, ask: asked, turn: turn - 1, done: true,
						error: text ? undefined : 'Lượt này chưa có phản hồi từ agent.' });
				}
			turns.current = turn;
			setAttachments(detail.attachments);
			setItems(list);
			setAssessErr(detail.attachments.length && !a ? (peekAssessError(caseId) ?? '') : '');
		};
		setFailed('');
		setAssessErr('');
		if (handoff) {
			// Let Strict Mode clean up its first effect before consuming the prompt.
			queueMicrotask(() => {
				if (!live || !takeHandoff(caseId)) return;
				ready.current = handoff.ready;
				show([{ session: handoff.session, messages: [], attachments: [] }, null]);
				void send(handoff.text, handoff.evidence, handoff.files);
			});
			return () => { live = false; };
		}
		if (hit) show(hit);
		else setItems(null);
		loadCase(caseId, 5000, ctl.signal).then(
			(fresh) => {
				if (live && !mutated.current && (!hit || (peekCase(caseId) === fresh && JSON.stringify(hit) !== JSON.stringify(fresh)))) show(fresh);
			},
			(e) => {
				if (live && !hit && !isAbort(e)) setFailed(errorText(e));
			},
		);
		return () => {
			live = false;
			ctl.abort();
		};
	}, [caseId, loadKey]);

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

	async function runExtractAndScore(cid: number, run: Run, signal: AbortSignal, log: Recorder, extractNow = statusRef.current?.available !== false): Promise<boolean> {
		const stop = () => {
			if (run.extract.phase !== 'done') run.extract = { phase: 'done', st: 'off' };
			patchCheck(cid, { run: snapshotRun(run), running: false, stopped: true });
			return false;
		};
		if (extractNow) {
			log.event({ type: 'status', stage: 'extracting' });
			run.extract = { phase: 'run' };
			try {
				await extract(caseId, signal);
				run.extract = { phase: 'done', st: 'ok' };
			} catch (e) {
				if (isAbort(e) || signal.aborted) return stop();
				log.event({ type: 'status', stage: 'extract_failed' });
				run.extract = { phase: 'done', st: 'err', note: errorText(e) };
			}
		} else if (!statusRef.current?.available) run.extract = { phase: 'done', st: 'off' };
		log.step({ label: 'Yêu cầu đánh giá bằng chứng', icon: 'scales' });
		try {
			run.a = await assessStream(caseId, log.event, signal);
			log.assessment(run.a);
		} catch (e) {
			if (isAbort(e) || signal.aborted) return stop();
			log.step({ label: 'Đánh giá bằng chứng không thành công', icon: 'warning' });
			run.failed = errorText(e);
		}
		patchCheck(cid, { run: snapshotRun(run), running: false, stopped: false });
		return true;
	}

	async function check(uploads: Upload[], signal: AbortSignal, log: Recorder) {
		const run: Run = { extract: { phase: 'wait' } };
		const cid = newId();
		const commit = () => patchCheck(cid, { run: snapshotRun(run) });
		add({ kind: 'check', id: cid, run, running: true });
		log.step({ label: `Tiếp nhận ${uploads.length} bằng chứng`, icon: 'plus' });
		const notReady = await ready.current.then(() => '', errorText);
		if (notReady) {
			Object.assign(run, { failed: notReady, extract: { phase: 'done', st: 'err', note: notReady } });
			patchCheck(cid, { run: snapshotRun(run), running: false });
			return false;
		}

		let nextIdx = 0;
		await Promise.all(
			Array.from({ length: Math.min(MAX_UPLOAD_CONCURRENCY, uploads.length) }, async () => {
				while (nextIdx < uploads.length && !signal.aborted) {
					const i = nextIdx++;
					const u = uploads[i];
					try {
						await addEvidence(caseId, u.form, signal);
						log.step({ label: `Đã nhận bằng chứng ${i + 1} · ${INPUT_LABEL[u.label.kind]}`, icon: INPUT_ICON[u.label.kind] });
					} catch (e) {
						if (isAbort(e) || signal.aborted) break;
						log.step({ label: `Không nhận được bằng chứng ${i + 1}`, icon: 'warning' });
						run.missed = [...(run.missed ?? []), u.label.name];
						toast(`Không thêm được ${u.label.name}: ${errorText(e)}`);
						commit();
					}
				}
			}),
		);
		const detail = signal.aborted ? null : await getCase(caseId, signal).catch(() => null);
		if (signal.aborted) {
			run.extract = { phase: 'done', st: 'off' };
			patchCheck(cid, { run: snapshotRun(run), running: false, stopped: true });
			return false;
		}
		if (detail) setAttachments(detail.attachments);
		commit();
		const complete = await runExtractAndScore(cid, run, signal, log);
		return complete ? (run.failed ? 'score_failed' : 'done') : false;
	}

	async function chat(message: string, log: Recorder, signal: AbortSignal, edit?: number): Promise<Outcome> {
		const bid = newId();
		const turn = edit ?? turns.current;
		turns.current = turn + 1;
		let lit = false;
		const touch = (fn: (r: Run) => void) => {
			lit = true;
			setItems((list) => {
				const last = list?.findLast((it): it is CheckItem => it.kind === 'check');
				if (!last) return list;
				return list!.map((it) => {
					if (it !== last) return it;
					const r = snapshotRun(it.run);
					fn(r);
					return { ...it, run: r };
				});
			});
		};
		add({ kind: 'bot', id: bid, text: '', ask: message, turn, done: false });
		let outcome: Outcome = 'done';
		let terminal = false;
		let writing = false;
		let heard = false;
		const handle = (ev: ChatEvent) => {
			if (terminal) return;
			heard = true;
			log.event(ev);
			if (ev.type === 'case')
				return touch((r) => {
					if (r.extract.phase !== 'done') r.extract = { phase: 'done', st: 'ok' };
					Object.assign(r, { a: ev.assessment, failed: undefined });
				});
			if (ev.type === 'status') {
				if (ev.stage === 'answering') writing = true;
				if (ev.stage === 'extracting') touch((r) => void (r.extract = { phase: 'run' }));
				if (ev.stage === 'extract_failed') touch((r) => void (r.extract = { phase: 'done', st: 'err', note: ev.detail ?? '' }));
				return;
			}
			if (ev.type === 'token') {
				if (!ev.text) return;
				if (!writing) log.event({ type: 'status', stage: 'answering' });
				writing = true;
				return patchBot(bid, (b) => ({ text: b.text + ev.text }));
			}
			if (ev.type === 'done') {
				terminal = true;
				log.finish('done');
				return patchBot(bid, (b) => ({ text: ev.content || b.text }));
			}
			if (ev.type === 'error') {
				terminal = true;
				outcome = 'error';
				log.finish(outcome);
				patchBot(bid, () => ({ error: ev.error }));
			}
		};
		try {
			await ready.current;
			signal.throwIfAborted();
			log.step({ label: 'Gửi câu hỏi đến trợ lý', icon: 'paper-plane-right-fill' });
			await streamChat(caseId, message, handle, signal, edit);
			if (!terminal) throw new Error('Mất kết nối trước khi nhận đủ phản hồi.');
		} catch (e) {
			if (terminal) return outcome;
			const aborted = signal.aborted || isAbort(e);
			outcome = aborted ? 'stopped' : 'error';
			if (!heard && !aborted) turns.current = turn;
			patchBot(bid, () => (aborted ? { stopped: true } : { error: errorText(e) }));
		} finally {
			patchBot(bid, () => ({ done: true }));
			if (lit)
				touch((r) => {
					if (r.extract.phase !== 'done') r.extract = { phase: 'done', st: 'off' };
				});
		}
		return outcome;
	}

	async function send(text: string, evidence: string, files: File[]) {
		mutated.current = true;
		setAssessErr('');
		const input = prepareInput(text, evidence, files);
		const uploads = input.uploads;
		// The first prompt can arrive before the background status request finishes.
		const available = statusRef.current?.available !== false;
		let message = available ? input.message : '';
		const bubble = message || undefined;
		if (!message && uploads.length && available) message = 'Đánh giá giúp tôi giao dịch này dựa trên các bằng chứng vừa gửi.';
		follow.current = true;
		add({ kind: 'me', id: newId(), text: bubble, evidence: uploads.map((u) => u.label), turn: message ? turns.current : undefined });
		const ctl = new AbortController();
		abort.current = ctl;
		setBusy(true);
		const log = startActivity(message ? turns.current : undefined);
		let outcome: Outcome = 'error';
		try {
			const result = uploads.length ? await check(uploads, ctl.signal, log) : 'done';
			if (result && !ctl.signal.aborted && message) outcome = await chat(message, log, ctl.signal);
			else if (result === 'done') outcome = 'done';
		} finally {
			log.finish(ctl.signal.aborted ? 'stopped' : outcome);
			if (abort.current === ctl) abort.current = null;
			setBusy(false);
			if (!ctl.signal.aborted) reloadCases();
		}
	}

	async function resend(turn: number, text: string) {
		mutated.current = true;
		setEditing(null);
		follow.current = true;
		setItems((list) =>
			(list ?? []).flatMap((x): Item[] => {
				if ((x.kind === 'bot' || x.kind === 'activity') && x.turn != null && x.turn >= turn) return [];
				if (x.kind !== 'me' || x.turn == null || x.turn < turn) return [x];
				if (x.turn === turn) return [{ ...x, text }];
				return x.evidence.length ? [{ ...x, text: undefined, turn: undefined }] : [];
			}),
		);
		const ctl = new AbortController();
		abort.current = ctl;
		setBusy(true);
		const log = startActivity(turn);
		let outcome: Outcome = 'error';
		try {
			outcome = await chat(text, log, ctl.signal, turn);
		} finally {
			log.finish(ctl.signal.aborted ? 'stopped' : outcome);
			if (abort.current === ctl) abort.current = null;
			setBusy(false);
			if (!ctl.signal.aborted) reloadCases();
		}
	}

	async function rescore(id: number, run: Run) {
		if (busy) return;
		mutated.current = true;
		setAssessErr('');
		const ctl = new AbortController();
		abort.current = ctl;
		setBusy(true);
		patchCheck(id, { running: true, stopped: false });
		const log = startActivity(undefined, id);
		const retry: Run = { ...snapshotRun(run), failed: undefined };
		try {
			await runExtractAndScore(id, retry, ctl.signal, log, !!statusRef.current?.available && (run.extract.st === 'err' || !!run.a?.missing?.includes('facts_not_extracted')));
		} finally {
			log.finish(ctl.signal.aborted ? 'stopped' : retry.failed || retry.extract.st === 'err' ? 'error' : 'done');
			if (abort.current === ctl) abort.current = null;
			setBusy(false);
		}
	}

	async function removeEvidence(attId: string, name: string) {
		if (busy) return;
		mutated.current = true;
		setAssessErr('');
		setBusy(true);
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
				return next.map((it) => (it === last ? { ...last, run: restoredRun(a) } : it));
			});
			toast(`Đã xoá ${name}.`, true);
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	}

	useEffect(
		() => () => {
			abort.current?.abort();
		},
		[],
	);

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
							<div className={s.errActs}>
								<button className="btn primary" type="button" onClick={() => setLoadKey((k) => k + 1)}>
									Thử lại
								</button>
								<Link className="btn" href="/">
									Về trang chủ
								</Link>
							</div>
						</div>
					</div>
				</Stage>
			</>
		);

	const bot = items?.slice(Math.max(0, items.findLastIndex((x) => x.kind === 'me'))).findLast((x): x is BotItem => x.kind === 'bot');
	const lastBot = bot?.id;
	const offline = status?.available === false;

	return (
		<>
			<Header />
			<Stage ref={stage}>
				<div className={s.thread} aria-live="polite">
					{items === null && (
						<>
							<div className={s.skelCard} aria-hidden="true">
								<div className={cx(s.skel, s.skelSm)} />
								<div className={cx(s.skel, s.skelLg)} />
							</div>
							<div className={cx(s.skelCard, s.skelTall)} aria-hidden="true">
								<div className={cx(s.skel, s.skelMd)} />
								<div className={cx(s.skel, s.skelLg)} />
								<div className={cx(s.skel, s.skelLg)} />
							</div>
						</>
					)}
					{items?.map((it) => {
						if (it.kind === 'me')
							return (
								<div key={it.id} className={cx(s.me, editing?.id === it.id && s.wide)}>
									{it.evidence.map((ev, i) => (
										<div key={ev.id ?? i} className={s.att}>
											<span className={s.attIc}>
												<Art icon={INPUT_ICON[ev.kind]} />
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
						if (it.kind === 'activity') return <ActivityLog key={it.id} activity={it.activity} />;
						if (it.kind === 'check')
							return (
								<div key={it.id} className={s.check}>
									{it.stopped && <div className={s.status}>Đã dừng.</div>}
									{!!it.run.missed?.length && <div className={s.status}>Chưa thêm được: {it.run.missed.join(', ')}</div>}
									{it.run.a && (
										<div className={s.reveal}>
											<EvidenceMap caseId={caseId} a={it.run.a} attachments={attachments} onChange={(a) => patchCheck(it.id, { run: { ...it.run, a } })} />
										</div>
									)}
									{!it.running && !it.stopped && ((!it.run.a && it.run.failed) || (it.run.extract.st === 'err' && status?.available)) && (
										<div className={s.errbox}>
											<b>{!it.run.a ? 'Chưa chấm được vụ này' : 'Chưa trích được dữ kiện từ mô hình AI'}</b>
											<span>{it.run.failed || it.run.extract.note}</span>
											<button className="btn" type="button" disabled={busy} onClick={() => void rescore(it.id, it.run)}>
												Thử lại
											</button>
										</div>
									)}
								</div>
							);
						return (
							<div key={it.id} className={s.bot}>
								{it.text && <Markdown text={it.done ? it.text : it.text.replace(/\[[a-f\d]{0,16}$/i, '')} sources={sources} />}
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
										<button type="button" aria-label="Sao chép" title="Sao chép" onClick={() => copy(copyWithCitations(it.text, sources, window.location.href))}>
											<Icon name="copy" />
										</button>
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
					{assessErr && (
						<div className={s.errbox}>
							<b>Chưa chấm được vụ này</b>
							<span>{assessErr}</span>
							<button className="btn" type="button" disabled={busy} onClick={() => setLoadKey((k) => k + 1)}>
								Thử lại
							</button>
						</div>
					)}
					<div ref={end} />
				</div>
			</Stage>
			<Dock>
				<Composer
					busy={busy}
					disabled={items === null}
					onStop={() => abort.current?.abort()}
					onSend={(text, evidence, files) => void send(text, evidence, files)}
					placeholder={status && !status.available ? 'Trợ lý đang tắt: chỉ thêm được bằng chứng ở hàng trên' : 'Hỏi về vụ này…'}
				/>
			</Dock>
		</>
	);
}
