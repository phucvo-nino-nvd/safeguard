'use client';

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { cx } from '@/lib/format';
import type { FlowNode, Phase, Status } from './graph';
import s from './pipeline.module.css';

const LABEL: Record<Status, string> = { ok: 'Xong', hit: 'Có dấu hiệu', nomatch: 'Không khớp', off: 'Chưa kiểm tra', err: 'Lỗi' };
const SPREAD = 13;
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

type Box = { x: number; y: number; w: number; h: number };
type Edge = { key: string; d: string; kind: string; on: boolean };
type Props = { nodes: FlowNode[]; running: boolean; seconds: number | null; startFolded?: boolean; onSettled?: () => void };

function edgeKind(src: FlowNode, dst: FlowNode) {
	if (src.phase === 'done' && (src.st === 'hit' || src.st === 'off' || src.st === 'err')) return src.st;
	if (dst.phase === 'done' && (dst.st === 'off' || dst.st === 'err')) return dst.st;
	return '';
}

function layout(nodes: FlowNode[], boxes: Map<string, Box>): Edge[] {
	const mid = (id: string) => boxes.get(id)!.y + boxes.get(id)!.h / 2;
	const pairs = nodes.flatMap((n) => n.from.filter((a) => boxes.has(a) && boxes.has(n.id)).map((a) => ({ a, b: n.id, y1: 0, y2: 0 })));
	const spread = (key: 'a' | 'b') => {
		const groups = new Map<string, typeof pairs>();
		for (const p of pairs) groups.set(p[key], [...(groups.get(p[key]) ?? []), p]);
		const other = key === 'a' ? 'b' : 'a';
		for (const [id, group] of groups) {
			group.sort((p, q) => mid(p[other]) - mid(q[other]));
			const gap = Math.min(SPREAD, (boxes.get(id)!.h - 16) / Math.max(group.length - 1, 1));
			group.forEach((p, i) => {
				p[key === 'a' ? 'y1' : 'y2'] = mid(id) + (i - (group.length - 1) / 2) * gap;
			});
		}
	};
	spread('a');
	spread('b');
	const byId = new Map(nodes.map((n) => [n.id, n]));
	return pairs.map((p) => {
		const ra = boxes.get(p.a)!;
		const rb = boxes.get(p.b)!;
		const x1 = ra.x + ra.w;
		const x2 = rb.x;
		const dx = (x2 - x1) / 2;
		const dst = byId.get(p.b)!;
		return {
			key: `${p.a}>${p.b}`,
			d: `M${x1},${p.y1} C${x1 + dx},${p.y1} ${x2 - dx},${p.y2} ${x2},${p.y2}`,
			kind: edgeKind(byId.get(p.a)!, dst),
			on: dst.phase !== 'wait',
		};
	});
}

function statusLine(n: FlowNode) {
	if (n.phase === 'run') return <i>Đang chạy</i>;
	if (n.phase === 'wait') return null;
	if (!n.st || (n.id === 'score' && n.st !== 'err')) return n.note;
	return (
		<>
			<i>{LABEL[n.st]}</i>
			{n.note}
		</>
	);
}

function ElapsedTimer({ running, seconds }: { running: boolean; seconds: number | null }) {
	const [elapsed, setElapsed] = useState(0);
	useEffect(() => {
		if (!running) return;
		setElapsed(0);
		const t0 = performance.now();
		const id = setInterval(() => setElapsed((performance.now() - t0) / 1000), 100);
		return () => clearInterval(id);
	}, [running]);
	const time = running ? elapsed : seconds;
	return <>{time == null ? <small>chưa đo</small> : `${time.toFixed(1)}s`}</>;
}

export function Pipeline({ nodes, running, seconds, startFolded = false, onSettled }: Props) {
	const [folded, setFolded] = useState(startFolded);
	const [step, setStep] = useState<number | null>(null);
	const [edges, setEdges] = useState<Edge[]>([]);
	const stage = useRef<HTMLDivElement>(null);
	const els = useRef(new Map<string, HTMLDivElement>());
	const settled = useRef(onSettled);
	const was = useRef(running);
	settled.current = onSettled;

	const cols = Array.from(new Set(nodes.map((n) => n.col))).sort((x, y) => x - y);
	const phaseOf = (n: FlowNode): Phase => {
		const rank = cols.indexOf(n.col);
		if (step === null || rank === 0 || rank < step) return n.phase;
		return rank === step ? 'run' : 'wait';
	};
	const shown = nodes.map((n) => ({ ...n, phase: phaseOf(n) }));
	const shownRef = useRef(shown);
	shownRef.current = shown;

	const draw = useCallback(() => {
		const el = stage.current;
		if (!el) return;
		const box = el.getBoundingClientRect();
		if (!box.width) return;
		const boxes = new Map<string, Box>();
		for (const [id, node] of els.current) {
			const r = node.getBoundingClientRect();
			boxes.set(id, { x: r.left - box.left, y: r.top - box.top, w: r.width, h: r.height });
		}
		const next = layout(shownRef.current, boxes);
		setEdges((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
	}, []);

	useLayoutEffect(draw, [nodes, folded, step, draw]);
	useEffect(() => {
		const el = stage.current;
		if (!el) return;
		const ro = new ResizeObserver(draw);
		ro.observe(el);
		return () => ro.disconnect();
	}, [draw]);
	useEffect(() => {
		const ended = was.current && !running;
		was.current = running;
		if (!ended) return;
		const t = setTimeout(
			() => {
				setFolded(true);
				settled.current?.();
			},
			reduced() ? 0 : 1300,
		);
		return () => clearTimeout(t);
	}, [running]);
	useEffect(() => {
		if (step === null) return;
		const t = setTimeout(() => setStep(step + 1 >= cols.length ? null : step + 1), 650);
		return () => clearTimeout(t);
	}, [step, cols.length]);

	const replay = () => {
		setFolded(false);
		setStep(reduced() || cols.length < 2 ? null : 1);
	};
	const groups = nodes.filter((n) => n.col === 0);
	const inputs = groups.reduce((n, g) => n + (g.count ?? 1), 0);
	const modules = nodes.length - groups.length;
	const failed = nodes.some((n) => n.id === 'score' && n.st === 'err');

	return (
		<section className={cx(s.flow, folded && s.folded)} aria-label="Luồng kiểm tra">
			<button className={cx(s.sum, failed && s.bad)} type="button" aria-expanded={!folded} onClick={replay}>
				<Icon name={failed ? 'warning' : 'check'} />
				<b>{failed ? 'Kiểm tra dở dang' : 'Đã kiểm tra'}</b>
				<span>
					· {modules} module{seconds != null && ` · ${seconds.toFixed(1)}s`}
				</span>
				<span className={s.sumMore}>
					Xem luồng <Icon name="caret-down" />
				</span>
			</button>
			<div className={s.body}>
				<div>
					<header className={s.head}>
						<div>
							<h3>Luồng kiểm tra</h3>
							<p>Bằng chứng đi qua từng module. Điểm do code tính, trợ lý chỉ giải thích.</p>
						</div>
						<dl className={s.kpi}>
							<div>
								<dt>Bằng chứng</dt>
								<dd>{inputs}</dd>
							</div>
							<div>
								<dt>Module</dt>
								<dd>{modules}</dd>
							</div>
							<div>
								<dt>Thời gian</dt>
								<dd>
									<ElapsedTimer running={running} seconds={seconds} />
								</dd>
							</div>
						</dl>
						<div className={cx(s.btns, running && s.hide)} aria-hidden={running || undefined}>
							<button className={s.knob} type="button" aria-label="Phát lại luồng" title="Phát lại" onClick={replay}>
								<Icon name="arrows-clockwise" />
							</button>
							<button className={cx(s.knob, s.flip)} type="button" aria-label="Thu gọn luồng" title="Thu gọn" onClick={() => setFolded(true)}>
								<Icon name="caret-down" />
							</button>
						</div>
					</header>
					<div className={s.scroll}>
						<div className={s.stage} ref={stage}>
							<svg className={s.svg} aria-hidden="true">
								{edges.map((e) => (
									<g key={e.key} className={cx(s.e, e.kind && s[e.kind], e.on && s.on)}>
										<path className={s.rb} d={e.d} pathLength={1} />
										<path className={s.co} d={e.d} pathLength={1} />
										<path className={s.gl} d={e.d} pathLength={1} />
									</g>
								))}
							</svg>
							<div className={s.cols}>
								{cols.map((c) => (
									<div key={c} className={cx(s.col, nodes.filter((n) => n.col === c).length > 2 && s.dense)}>
										{shown
											.filter((n) => n.col === c)
											.map((n) => (
												<div
													key={n.id}
													ref={(el) => {
														if (el) els.current.set(n.id, el);
														else els.current.delete(n.id);
													}}
													className={cx(s.node, n.phase !== 'wait' && s.show, n.phase === 'run' && s.run, n.id === 'score' && s.out)}
													data-st={n.phase === 'done' ? (n.id === 'score' && n.score != null ? 'score' : n.st) : undefined}
													data-sev={n.sev}
													title={n.phase === 'done' && n.note ? `${n.title}: ${n.note}` : undefined}
												>
													<span className={s.nodeIc}>
														<Icon name={n.icon} />
													</span>
													<span className={s.tx}>
														<b>{n.title}</b>
														{n.sub && <small>{n.sub}</small>}
													</span>
													{n.id === 'score' && (
														<span className={s.score}>
															<b>{n.phase === 'done' && n.score != null ? n.score : '··'}</b>
															<small>/100</small>
														</span>
													)}
													{c > 0 && <span className={s.st}>{statusLine(n)}</span>}
												</div>
											))}
									</div>
								))}
							</div>
						</div>
					</div>
				</div>
			</div>
		</section>
	);
}
