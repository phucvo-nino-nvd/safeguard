'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { Art } from '@/features/pipeline/logo';
import { useToast } from '@/components/toast';
import { Composer, productPhotos } from '@/features/composer/composer';
import { INPUT_ICON, hostOf, inputKind, type InputKind, type Run } from '@/features/pipeline/graph';
import { Pipeline } from '@/features/pipeline/pipeline';
import { Kpis, VerdictCard } from '@/features/report/verdict-card';
import { Dock, Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { URLISH, cx, errorText } from '@/lib/format';
import {
	addEvidence, assess, assessStream, deleteEvidence, extract, getCase, loadCase, peekAssessError, peekCase, staticReportUrl, streamChat,
	type Assessment, type Attachment, type CaseDetail, type ChatEvent,
} from '@/shared/api/client';
import { peekHandoff, takeHandoff } from './handoff';
import { Reply, Status } from './markdown';
import s from './thread.module.css';

const IMAGE = /\.(png|jpe?g|webp|gif|bmp|heic)$/i;
const AUDIO = /\.(mp3|wav|m4a|ogg|webm)$/i;
const STAGE: Record<string, string> = {
	extracting: 'Đang trích dữ kiện từ bằng chứng mới…',
	thinking: 'Đang suy nghĩ…',
	answering: 'Đang trả lời…',
	detect: 'Đang chạy bộ phát hiện…',
	lookup: 'Đang tra cứu ngoài…',
	score: 'Đang chấm điểm…',
};
const EXTRACTED = 'giá, cọc, cách trả, người bán';
const OFFLINE = 'Bật kết nối mạng để gửi lại';
const MAX_UPLOAD_CONCURRENCY = 3;

type Evidence = { name: string; kind: InputKind; id?: string };
type MeItem = { kind: 'me'; id: number; text?: string; evidence: Evidence[]; turn?: number };
type CheckItem = { kind: 'check'; id: number; run: Run; running: boolean; seconds: number | null; shown: boolean; folded: boolean; stopped?: boolean };
type BotItem = { kind: 'bot'; id: number; text: string; ask?: string; turn?: number; status?: string; tools: string[]; error?: string; stopped?: boolean; done: boolean };
type Item = MeItem | CheckItem | BotItem;
type Upload = { label: Evidence; form: FormData };

const isAbort = (e: unknown) => e instanceof DOMException && e.name === 'AbortError';
const snapshotRun = (run: Run): Run => ({ ...run, inputs: run.inputs.map((x) => ({ ...x })), extract: { ...run.extract }, tools: run.tools?.map((x) => ({ ...x })) });
const toolLabel = (name: string, args: Record<string, unknown> = {}, result?: unknown) => {
	const done = result !== undefined;
	if (name === 'web_search') {
		const n = Array.isArray((result as { results?: unknown[] })?.results) ? (result as { results: unknown[] }).results.length : 0;
		return done ? `Đã tìm “${args.query ?? ''}” · ${n} trang web` : `Đang tìm trên web: “${args.query ?? ''}”`;
	}
	if (name === 'fetch_page') return `${done ? 'Đã đọc' : 'Đang đọc'} trang ${hostOf(String(args.url ?? ''))}`;
	if (name === 'analyze_content') return done ? 'Đã phân tích lại bằng chứng' : 'Đang phân tích lại bằng chứng';
	return `${done ? 'Đã dùng' : 'Đang dùng'} công cụ ${name}`;
};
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

const seedInput = (att: Attachment, i: number): Run['inputs'][number] => ({ key: `s${i}`, kind: inputKind(att.kind), name: nameOf(att), phase: 'done', artifactId: att.artifact_id, blocks: blocksOf(att) });

function restoredRun(atts: Attachment[], a: Assessment): Run {
	return {
		inputs: atts.map(seedInput),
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
	const { status, reloadCases, cases } = useShell();
	const caseTitle = cases?.find((c) => c.id === caseId)?.title;
	const toast = useToast();
	const [items, setItems] = useState<Item[] | null>(null);
	const [attachments, setAttachments] = useState<Attachment[]>([]);
	const [failed, setFailed] = useState('');
	const [assessErr, setAssessErr] = useState('');
	const mutated = useRef(false);
	const [loadKey, setLoadKey] = useState(0);
	const [busy, setBusy] = useState(false);
	const [flowOpen, setFlowOpen] = useState(false);
	const [editing, setEditing] = useState<{ id: number; text: string } | null>(null);
	const turns = useRef(0);
	const nextId = useRef(0);
	const abort = useRef<AbortController | null>(null);
	const ready = useRef<Promise<unknown>>(Promise.resolve());
	const stage = useRef<HTMLDivElement>(null);
	const end = useRef<HTMLDivElement>(null);
	const follow = useRef(true);
	const reply = useRef<HTMLDivElement>(null);
	const replyFollow = useRef(true);
	const replyId = useRef<unknown>(null);
	const statusRef = useRef(status);
	statusRef.current = status;

	const newId = () => nextId.current++;
	const add = (item: Item) => setItems((list) => [...(list ?? []), item]);
	const patchCheck = (id: number, patch: Partial<CheckItem>) =>
		setItems((list) => list?.map((it) => (it.id === id && it.kind === 'check' ? { ...it, ...patch } : it)) ?? list);
	const patchBot = (id: number, fn: (b: BotItem) => Partial<BotItem>) =>
		setItems((list) => list?.map((it) => (it.id === id && it.kind === 'bot' ? { ...it, ...fn(it) } : it)) ?? list);
	const reveal = (id: number) => {
		setItems((list) => list?.map((it) => (it.kind === 'check' ? { ...it, shown: it.id === id } : it)) ?? list);
	};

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
			if (detail.attachments.length) {
				const first = messages[0]?.role === 'user' ? messages.shift() : undefined;
				const evidence = detail.attachments.map((att) => ({ name: nameOf(att), kind: inputKind(att.kind), id: att.id }));
				list.push(first ? { kind: 'me', id: newId(), text: first.content, evidence, turn: turn++ } : { kind: 'me', id: newId(), evidence });
				if (first) asked = first.content;
				if (a) list.push({ kind: 'check', id: newId(), run: restoredRun(detail.attachments, a), running: false, seconds: loadSecs(caseId), shown: true, folded: true });
			}
			for (const m of messages)
				if (m.role === 'user') {
					asked = m.content;
					list.push({ kind: 'me', id: newId(), text: m.content, evidence: [], turn: turn++ });
				} else if (m.role === 'assistant' && m.content) list.push({ kind: 'bot', id: newId(), text: m.content, ask: asked, turn: turn - 1, tools: [], done: true });
			turns.current = turn;
			setAttachments(detail.attachments);
			setItems(list);
			setAssessErr(detail.attachments.length && !a ? (peekAssessError(caseId) ?? '') : '');
		};
		setFailed('');
		setAssessErr('');
		if (handoff) {
			const t = setTimeout(() => {
				if (!takeHandoff(caseId)) return;
				ready.current = handoff.ready;
				show([{ session: handoff.session, messages: [], attachments: [] }, null]);
				void send(handoff.text, handoff.evidence, handoff.files);
			});
			return () => clearTimeout(t);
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
		const el = reply.current;
		const id = items?.findLast((x) => x.kind === 'bot')?.id;
		if (id !== replyId.current) replyFollow.current = true;
		replyId.current = id;
		if (el && replyFollow.current) el.scrollTop = el.scrollHeight;
	}, [items]);

	async function runExtractAndScore(cid: number, run: Run, t0: number, signal: AbortSignal, extractNow = !!statusRef.current?.available): Promise<boolean> {
		const commit = () => patchCheck(cid, { run: snapshotRun(run) });
		const stop = () => {
			if (run.extract.phase !== 'done') run.extract = { phase: 'done', st: 'off', note: 'đã dừng' };
			run.scoring = 'done';
			run.assessing = undefined;
			patchCheck(cid, { run: snapshotRun(run), running: false, stopped: true });
			return false;
		};
		if (extractNow) {
			run.extract = { phase: 'run' };
			commit();
			try {
				await extract(caseId, signal);
				run.extract = { phase: 'done', st: 'ok', note: EXTRACTED };
			} catch (e) {
				if (isAbort(e) || signal.aborted) return stop();
				run.extract = { phase: 'done', st: 'err', note: errorText(e) };
			}
		} else if (!statusRef.current?.available) run.extract = { phase: 'done', st: 'off', note: 'trợ lý đang tắt' };
		run.scoring = 'run';
		commit();
		try {
			run.a = await assessStream(
				caseId,
				(ev) => {
					if (ev.type !== 'status' || ev.stage !== 'assessing') return;
					run.assessing = ev.name;
					commit();
				},
				signal,
			);
		} catch (e) {
			if (isAbort(e) || signal.aborted) return stop();
			run.failed = errorText(e);
		}
		run.scoring = 'done';
		run.assessing = undefined;
		const seconds = (performance.now() - t0) / 1000;
		saveSecs(caseId, seconds);
		patchCheck(cid, { run: snapshotRun(run), running: false, seconds, shown: true, stopped: false });
		return true;
	}

	async function check(uploads: Upload[], signal: AbortSignal): Promise<boolean> {
		const t0 = performance.now();
		const stamp = Date.now();
		const run: Run = {
			inputs: uploads.map((u, i) => ({ key: `n${stamp}-${i}`, kind: u.label.kind, name: u.label.name, phase: 'wait' })),
			extract: { phase: 'wait' },
			scoring: 'wait',
		};
		const cid = newId();
		const commit = () => patchCheck(cid, { run: snapshotRun(run) });
		add({ kind: 'check', id: cid, run, running: true, seconds: null, shown: false, folded: false });
		const notReady = await ready.current.then(() => '', errorText);
		if (notReady) {
			for (const inp of run.inputs) Object.assign(inp, { phase: 'done', error: notReady });
			Object.assign(run, { failed: notReady, extract: { phase: 'done', st: 'err', note: notReady }, scoring: 'done' });
			patchCheck(cid, { run: snapshotRun(run), running: false, shown: true });
			return false;
		}

		let nextIdx = 0;
		await Promise.all(
			Array.from({ length: Math.min(MAX_UPLOAD_CONCURRENCY, uploads.length) }, async () => {
				while (nextIdx < uploads.length && !signal.aborted) {
					const i = nextIdx++;
					const u = uploads[i];
					const inp = run.inputs[i];
					inp.phase = 'run';
					commit();
					try {
						inp.artifactId = (await addEvidence(caseId, u.form, signal)).artifact_id;
					} catch (e) {
						if (isAbort(e) || signal.aborted) {
							inp.error = 'Đã dừng';
							break;
						}
						inp.error = errorText(e);
						toast(`Không thêm được ${u.label.name}: ${inp.error}`);
					} finally {
						inp.phase = 'done';
						commit();
					}
				}
			}),
		);
		const detail = signal.aborted ? null : await getCase(caseId, signal).catch(() => null);
		for (const inp of run.inputs) inp.phase = 'done';
		if (signal.aborted) {
			run.extract = { phase: 'done', st: 'off', note: 'đã dừng' };
			run.scoring = 'done';
			patchCheck(cid, { run: snapshotRun(run), running: false, stopped: true });
			return false;
		}
		if (detail) {
			setAttachments(detail.attachments);
			for (const inp of run.inputs) inp.blocks = blocksOf(detail.attachments.find((x) => x.artifact_id === inp.artifactId));
		}
		commit();
		return runExtractAndScore(cid, run, t0, signal);
	}

	async function chat(message: string, edit?: number, externalSignal?: AbortSignal) {
		const bid = newId();
		const turn = edit ?? turns.current;
		turns.current = turn + 1;
		const args: Record<string, Record<string, unknown>> = {};
		let lit = false;
		const touch = (fn: (r: Run) => void, running = true) => {
			lit = true;
			setItems((list) => {
				const last = list?.findLast((it): it is CheckItem => it.kind === 'check');
				if (!last) return list;
				return list!.map((it) => {
					if (it !== last) return it;
					const r = snapshotRun(it.run);
					fn(r);
					return { ...it, run: r, running };
				});
			});
		};
		const say = (text: string) => patchBot(bid, () => ({ status: text }));
		touch((r) => Object.assign(r, { assessing: undefined, tools: [] }));
		add({ kind: 'bot', id: bid, text: '', ask: message, turn, status: STAGE.thinking, tools: [], done: false });
		const ownCtl = externalSignal ? null : new AbortController();
		const signal = externalSignal ?? ownCtl!.signal;
		if (ownCtl) abort.current = ownCtl;
		let heard = false;
		const handle = (ev: ChatEvent) => {
			heard = true;
			if (ev.type === 'case')
				return touch((r) => {
					if (r.extract.phase !== 'done') r.extract = { phase: 'done', st: 'ok', note: EXTRACTED };
					Object.assign(r, { scoring: 'done', a: ev.assessment, failed: undefined, assessing: undefined });
				});
			if (ev.type === 'tool_call') {
				args[ev.name] = ev.arguments ?? {};
				const label = toolLabel(ev.name, args[ev.name]);
				patchBot(bid, () => ({ status: `${label}…` }));
				return touch((r) => Object.assign(r, { tools: [...(r.tools ?? []), { name: ev.name, label, phase: 'run' }] }));
			}
			if (ev.type === 'tool_result') {
				const label = toolLabel(ev.name, args[ev.name], ev.result ?? null);
				touch((r) => {
					const live = r.tools?.findLast((x) => x.name === ev.name && x.phase === 'run');
					if (live) Object.assign(live, { label, phase: 'done' });
				});
				return patchBot(bid, (b) => ({ tools: [...b.tools, label], status: STAGE.thinking }));
			}
			if (ev.type === 'status') {
				if (ev.stage === 'extracting') touch((r) => Object.assign(r, { extract: { phase: 'run' }, scoring: 'wait' }));
				if (ev.stage === 'assessing' && ev.name) {
					const name = ev.name;
					touch((r) => {
						if (r.extract.phase === 'run') r.extract = { phase: 'done', st: 'ok', note: EXTRACTED };
						Object.assign(r, { scoring: 'run', assessing: name });
					});
					return say(STAGE[name] ?? STAGE.thinking);
				}
				if (ev.stage === 'extract_failed') touch((r) => void (r.extract = { phase: 'done', st: 'err', note: ev.detail ?? '' }));
				const text = ev.stage === 'tool' ? `Đang dùng công cụ ${ev.name ?? ''}…` : ev.stage === 'extract_failed' ? `Trích dữ kiện thất bại: ${ev.detail ?? ''}` : STAGE[ev.stage];
				if (text) say(text);
				return;
			}
			if (ev.type === 'token') {
				if (!ev.text) return;
				return patchBot(bid, (b) => ({ text: b.text + ev.text, status: undefined }));
			}
			if (ev.type === 'done') {
				return patchBot(bid, (b) => ({ text: ev.content || b.text, status: undefined }));
			}
			if (ev.type === 'error') patchBot(bid, () => ({ error: ev.error, status: undefined }));
		};
		try {
			await ready.current;
			await streamChat(caseId, message, handle, signal, edit);
		} catch (e) {
			const aborted = signal.aborted || isAbort(e);
			if (!heard && !aborted) turns.current = turn;
			patchBot(bid, () => (aborted ? { stopped: true } : { error: errorText(e) }));
		} finally {
			if (ownCtl && abort.current === ownCtl) abort.current = null;
			patchBot(bid, () => ({ done: true, status: undefined }));
			if (lit)
				touch((r) => {
					if (r.extract.phase !== 'done') r.extract = { phase: 'done', st: 'off', note: 'đã dừng' };
					r.scoring = 'done';
					r.assessing = undefined;
					for (const x of r.tools ?? []) x.phase = 'done';
				}, false);
		}
	}

	async function send(text: string, evidence: string, files: File[]) {
		mutated.current = true;
		setAssessErr('');
		const uploads = files.map((f) => upload({ name: f.name, kind: fileKind(f) }, 'file', f));
		let message = text;
		if (text && URLISH.test(text)) {
			evidence = [evidence, text].filter(Boolean).join('\n');
			message = '';
		} else if (text) {
			const links = (text.match(/https?:\/\/\S+/gi) ?? []).map((l) => l.replace(/[),.;!?]+$/, ''));
			for (const l of new Set(links)) uploads.push(upload({ name: l, kind: 'url' }, 'url', l));
			if (links.length) message = text.replace(/https?:\/\/\S+/gi, '').trim();
		}
		const lines = evidence.split('\n').map((l) => l.trim()).filter(Boolean);
		if (lines.length && lines.every((l) => URLISH.test(l))) for (const l of lines) uploads.push(upload({ name: l, kind: 'url' }, 'url', l));
		else if (lines.length) uploads.push(upload({ name: 'Đoạn chữ dán vào', kind: 'text' }, 'text', evidence));
		if (!statusRef.current?.available) message = '';
		const bubble = message || undefined;
		if (!message && uploads.length && statusRef.current?.available) message = 'Đánh giá giúp tôi giao dịch này dựa trên các bằng chứng vừa gửi.';
		follow.current = true;
		add({ kind: 'me', id: newId(), text: bubble, evidence: uploads.map((u) => u.label), turn: message ? turns.current : undefined });
		const ctl = new AbortController();
		abort.current = ctl;
		setBusy(true);
		try {
			let ok = true;
			if (uploads.length) ok = await check(uploads, ctl.signal);
			if (ok && !ctl.signal.aborted && message) await chat(message, undefined, ctl.signal);
		} finally {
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
				if (x.kind === 'bot' && x.turn != null && x.turn >= turn) return [];
				if (x.kind !== 'me' || x.turn == null || x.turn < turn) return [x];
				if (x.turn === turn) return [{ ...x, text }];
				return x.evidence.length ? [{ ...x, text: undefined, turn: undefined }] : [];
			}),
		);
		const ctl = new AbortController();
		abort.current = ctl;
		setBusy(true);
		try {
			await chat(text, turn, ctl.signal);
		} finally {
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
		try {
			await runExtractAndScore(id, { ...snapshotRun(run), failed: undefined }, performance.now(), ctl.signal, !!statusRef.current?.available && (run.extract.st === 'err' || !!run.a?.missing?.includes('facts_not_extracted')));
		} finally {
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
				return next.map((it) => (it === last ? { ...last, run: restoredRun(detail.attachments, a), shown: true } : it));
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
				<Foot />
			</>
		);

	const verdict = items?.findLast((it): it is CheckItem => it.kind === 'check' && it.shown && !!it.run.a)?.run.a;

	const lastCheck = items?.findLast((x) => x.kind === 'check')?.id;
	const bot = items?.slice(Math.max(0, items.findLastIndex((x) => x.kind === 'me'))).findLast((x): x is BotItem => x.kind === 'bot');
	const lastBot = bot?.id;
	const offline = !status?.available;

	return (
		<>
			<Header exportHref={verdict ? staticReportUrl(caseId) : undefined} />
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
						if (it.kind === 'check')
							return (
								<div key={it.id} className={s.check}>
									<Pipeline run={it.run} title={caseTitle} running={it.running} seconds={it.seconds} startFolded={it.folded} onSettled={() => reveal(it.id)} open={flowOpen && it.id === lastCheck} onOpen={setFlowOpen} />
									{it.running && it.run.extract.phase === 'run' && status?.backend === 'ollama' && (
										<Status text="Đang chạy mô hình cục bộ (Ollama) để trích dữ kiện — có thể mất 15–45 giây…" />
									)}
									{it.stopped && <div className={s.status}>Đã dừng.</div>}
									{it.shown && it.run.a && (
										<div className={s.reveal}>
											<VerdictCard caseId={caseId} a={it.run.a} attachments={attachments} onChange={(a) => patchCheck(it.id, { run: { ...it.run, a } })} />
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
								<Reply tools={it.tools} text={it.text} status={it.status} />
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
				{bot && (
					<div
						className={s.flowReply}
						ref={reply}
						onScroll={(e) => {
							const el = e.currentTarget;
							replyFollow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
						}}
					>
						<Reply tools={bot.tools} text={bot.text} status={bot.status} />
					</div>
				)}
				<Composer
					head={verdict && <Kpis a={verdict} />}
					busy={busy}
					disabled={items === null}
					onStop={() => abort.current?.abort()}
					onSend={(text, evidence, files) => void send(text, evidence, files)}
					placeholder={status && !status.available ? 'Trợ lý đang tắt: chỉ thêm được bằng chứng ở hàng trên' : 'Hỏi về vụ này…'}
				/>
			</Dock>
			<Foot />
		</>
	);
}
