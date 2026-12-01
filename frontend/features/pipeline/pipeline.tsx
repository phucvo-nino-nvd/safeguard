'use client';

import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '@/components/icon';
import { Logo, StageArt, isStage } from './logo';
import { cx } from '@/lib/format';
import type { Assessment } from '@/shared/api/client';
import type { Branch, FlowNode, Leaf, Status } from './graph';
import s from './pipeline.module.css';

const LABEL: Record<Status, string> = { hit: 'Có dấu hiệu', err: 'Lỗi', ok: 'Đã kiểm tra', nomatch: 'Không khớp', off: 'Chưa kiểm tra' };
const FILL: Record<Status, number> = { hit: 1, err: 2, off: 2, nomatch: 3, ok: 3 };
const WEIGHT: Record<Status, number> = { hit: 1, err: 0.7, off: 0.5, nomatch: 0.3, ok: 0.2 };
const STATS = ['score', 'lookup', 'detect', 'intake', 'deep', 'extract'];
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

type Box = { x: number; y: number; w: number; h: number };
type Edge = { key: string; d: string; on: boolean; delay: number; lit?: boolean; end?: [number, number]; color?: string };
type Pick = { tree: Branch[]; sel?: Branch; leaf?: Leaf; onPick: (id: string) => void; onLeaf: (id: string | null) => void };
type Props = { nodes: FlowNode[]; tree: Branch[]; a?: Assessment; title?: string; running: boolean; seconds: number | null; startFolded?: boolean; onSettled?: () => void };

const count = (b: Branch) => (b.phase === 'done' || b.leaves.length ? b.leaves.length : '··');
const vars = (v: Record<string, string | number>) => v as CSSProperties;

const ROW = 40;
const RADIUS = ROW * 11.5;

function stem(x1: number, y1: number, b: Box) {
	const x2 = b.x;
	const y2 = b.y + b.h / 2;
	const k = (x2 - x1) * 0.42;
	return `M${x1},${y1} C${x1 + k},${y1} ${x2 - k},${y2} ${x2},${y2}`;
}

function twig(x1: number, y1: number, b: Box) {
	const x2 = b.x - 9;
	const y2 = b.y + b.h / 2;
	const w = x2 - x1;
	const h = y2 - y1;
	return { d: `M${x1},${y1} C${x1 + w * 0.45},${y1 + h * 0.05} ${x2 - w * 0.55},${y2 - h * 0.25} ${x2},${y2}`, end: [x2, y2] as [number, number], tilt: Math.min(1, Math.abs(h) / (RADIUS * 0.7)) };
}

const Glyph = ({ l }: { l: { id?: string; icon: Leaf['icon']; logo?: Leaf['logo'] } }) =>
	l.logo ? <Logo k={l.logo} /> : l.id && isStage(l.id) ? <StageArt id={l.id} /> : <Icon name={l.icon} />;

function Bars({ st }: { st: Status }) {
	return (
		<span className={s.bars} data-st={st}>
			{[0, 1, 2].map((i) => (
				<i key={i} className={i < FILL[st] ? s.fill : undefined} />
			))}
		</span>
	);
}

function Detail({ branch, leaf }: { branch?: Branch; leaf?: Leaf }) {
	if (leaf)
		return (
			<>
				<small className={s.kicker}>
					<Glyph l={leaf} />
					{branch?.title}
				</small>
				<b className={s.dTitle}>{leaf.title}</b>
				<span className={s.pill} data-st={leaf.st}>
					{LABEL[leaf.st]}
				</span>
				{leaf.sub && <p className={s.dim}>{leaf.sub}</p>}
				{leaf.note && <p>{leaf.note}</p>}
				{leaf.quote && <blockquote>“{leaf.quote}”</blockquote>}
				{leaf.url && (
					<a className={s.explore} href={leaf.url} target="_blank" rel="noopener noreferrer nofollow">
						Mở trang <Icon name="caret-right" />
					</a>
				)}
			</>
		);
	if (!branch) return null;
	const tally = (Object.keys(LABEL) as Status[]).map((k) => [k, branch.leaves.filter((l) => l.st === k).length] as const).filter(([, n]) => n);
	return (
		<>
			<small className={s.kicker}>
				<Icon name={branch.icon} />
				Nhóm
			</small>
			<b className={s.dTitle}>{branch.title}</b>
			<div className={s.big}>
				<b>{count(branch)}</b>
				<small>mục</small>
			</div>
			{branch.phase === 'run' ? (
				<p className={s.dim}>Đang chạy…</p>
			) : (
				<ul className={s.tally}>
					{tally.map(([k, n]) => (
						<li key={k} data-st={k}>
							<i />
							{LABEL[k]}
							<b>{n}</b>
						</li>
					))}
				</ul>
			)}
			{branch.leaves.length > 0 && <p className={s.dim}>Chọn một mục để xem chi tiết.</p>}
		</>
	);
}

function Tree({ tree, sel, leaf, onPick, onLeaf, nodes, title, zoom = 1, wide = false, aside }: Pick & { nodes: FlowNode[]; title?: string; zoom?: number; wide?: boolean; aside?: ReactNode }) {
	const [view, setView] = useState<{ edges: Edge[]; grad: [number, number]; arc: Record<string, [number, number]> }>({ edges: [], grad: [0, 1], arc: {} });
	const [intro, setIntro] = useState(true);
	const stage = useRef<HTMLDivElement>(null);
	const els = useRef(new Map<string, HTMLElement>());
	const gid = `g${useId().replace(/:/g, '')}`;
	const ref = (id: string) => (el: HTMLElement | null) => {
		if (el) els.current.set(id, el);
		else els.current.delete(id);
	};
	useEffect(() => {
		const id = setTimeout(() => setIntro(false), 1800);
		return () => clearTimeout(id);
	}, []);
	const base = intro ? 1.05 : 0.05;
	const score = nodes.find((n) => n.id === 'score');
	const ready = score?.phase === 'done' && score.score != null;
	const hits = tree.find((b) => b.id === 'score')?.leaves.length ?? 0;

	const draw = useCallback(() => {
		const el = stage.current;
		if (!el) return;
		const box = el.getBoundingClientRect();
		if (!box.width) return;
		const at = (id: string): Box | null => {
			const r = els.current.get(id)?.getBoundingClientRect();
			return r ? { x: (r.left - box.left) / zoom, y: (r.top - box.top) / zoom, w: r.width / zoom, h: r.height / zoom } : null;
		};
		const orb = at('orb');
		const edges: Edge[] = [];
		tree.forEach((b, i) => {
			const bb = at(`b-${b.id}`);
			if (orb && bb) edges.push({ key: `core>${b.id}`, d: stem(orb.x + orb.w + 6, orb.y + orb.h / 2, bb), on: b.phase !== 'wait', delay: 0.2 + i * 0.1, lit: b.id === sel?.id });
		});
		const sb = sel && at(`b-${sel.id}`);
		const list = at('leaves');
		let grad: [number, number] = [0, 1];
		const arc: Record<string, [number, number]> = {};
		if (sel && sb && list) {
			const pad = parseFloat(getComputedStyle(els.current.get('leaves')!).paddingLeft) || 0;
			const x0 = list.x + pad;
			const cy = orb ? orb.y + orb.h / 2 : sb.y + sb.h / 2;
			const r = x0 - (orb ? orb.x + orb.w / 2 : sb.x);
			const stacked = pad < 30 || r <= 40 || list.y >= sb.y + sb.h - 4;
			if (!stacked) {
				grad = [sb.x + sb.w, sb.x + sb.w + 120];
				sel.leaves.forEach((l, i) => {
					const lb = at(`l-${l.id}`);
					if (!lb) return;
					const y = lb.y + lb.h / 2;
					const dy = Math.min(Math.abs(y - cy), r);
					const off = Math.min(pad - 24, r - Math.sqrt(r * r - dy * dy));
					arc[l.id] = [-Math.round(off), Math.round(Math.max(0.35, 1 - Math.max(0, dy / r - 0.3) * 3) * 100) / 100];
					if (y < list.y || y > list.y + list.h) return;
					const tw = twig(sb.x + sb.w, sb.y + sb.h / 2, { ...lb, x: x0 - off });
					edges.push({ key: `${sel.id}>${l.id}`, d: tw.d, end: tw.end, color: `color-mix(in srgb, #ecd29c ${Math.round(tw.tilt * 100)}%, #93e2ea)`, on: true, delay: base + Math.min(i, 20) * 0.04, lit: true });
				});
			}
		}
		const next = { edges, grad, arc };
		setView((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
	}, [tree, sel, base, zoom]);

	useLayoutEffect(draw, [draw]);
	useEffect(() => {
		const el = stage.current;
		if (!el) return;
		const ro = new ResizeObserver(draw);
		ro.observe(el);
		return () => ro.disconnect();
	}, [draw]);

	return (
		<div className={cx(s.tree, wide && s.wide)}>
			<div className={s.scroll}>
				<div className={s.stage} ref={stage} style={zoom !== 1 ? { transform: `scale(${zoom})` } : undefined}>
					<svg className={s.svg} aria-hidden="true">
						<defs>
							<linearGradient id={gid} gradientUnits="userSpaceOnUse" x1={view.grad[0]} x2={view.grad[1]} y1="0" y2="0">
								<stop offset="0" stopColor="#fff6dc" />
								<stop offset="1" stopColor="#fff6dc" stopOpacity="0" />
							</linearGradient>
							<radialGradient id={`${gid}d`} cx=".35" cy=".35" r=".75">
								<stop offset="0" stopColor="#fff3cf" />
								<stop offset=".45" stopColor="#d8b46e" />
								<stop offset="1" stopColor="#6b4e1f" />
							</radialGradient>
						</defs>
						{view.edges.map((e) => (
							<g key={e.key} className={cx(s.e, e.on && s.on, e.lit && s.lit, e.end && s.twig)} style={vars({ '--d': `${e.delay}s`, ...(e.color ? { '--c': e.color } : {}) })}>
								<path className={s.co} d={e.d} pathLength={1} />
								{e.end && <path className={s.sheen} d={e.d} style={{ stroke: `url(#${gid})` }} />}
								<path className={s.gl} d={e.d} pathLength={1} />
								{e.end && <circle className={s.dot} cx={e.end[0]} cy={e.end[1]} r={3.6} fill={`url(#${gid}d)`} />}
							</g>
						))}
					</svg>
					<div className={s.core}>
						<div className={s.coreHead}>
							{title && <b>{title}</b>}
							<span>{score?.phase === 'done' ? <>Điểm <em>{ready ? score.score : '··'}</em> / 100</> : 'Đang chấm điểm…'}</span>
						</div>
						<button type="button" className={cx(s.globe, score?.phase === 'run' && s.run)} onClick={() => onLeaf(null)} aria-label={ready ? `Điểm ${score.score}/100, ${score.note}` : 'Đang chấm điểm'}>
							<span className={s.disk} aria-hidden="true" />
							<span className={s.fur} aria-hidden="true" />
							<span className={cx(s.fur, s.fur2)} aria-hidden="true" />
							<span className={s.orb} ref={ref('orb')} />
						</button>
						{score?.phase === 'done' && (
							<div className={s.coreTags} data-sev={score.sev}>
								<i>{score.note}</i>
								<small>{hits} dấu hiệu</small>
							</div>
						)}
					</div>
					<div className={s.branches}>
						{tree.map((b, i) => (
							<button
								key={b.id}
								type="button"
								ref={ref(`b-${b.id}`)}
								className={cx(s.branch, b.id === sel?.id && s.sel, b.phase === 'run' && s.run, b.phase === 'wait' && s.wait)}
								data-st={b.phase === 'done' ? b.st : undefined}
								style={vars({ '--i': i })}
								aria-pressed={b.id === sel?.id}
								onClick={() => onPick(b.id)}
							>
								<span className={s.bTop}>
									<span className={cx(s.bIc, s.glass)}>
										<Glyph l={b} />
									</span>
									<b>{count(b)}</b>
								</span>
								<span className={s.bLabel}>{b.title}</span>
							</button>
						))}
					</div>
					<ul className={s.leaves} ref={ref('leaves')} onScroll={draw} onAnimationEnd={draw}>
						{sel?.leaves.map((l, i) => {
							const [x, o] = view.arc[l.id] ?? [0, 1];
							return (
								<li key={`${sel.id}-${l.id}`} style={vars({ '--d': `${base + 0.3 + Math.min(i, 20) * 0.04}s`, '--x': `${x}px`, '--o': o })}>
									<button
										type="button"
										ref={ref(`l-${l.id}`)}
										className={cx(s.leaf, l.id === leaf?.id && s.sel)}
										data-st={l.st}
										aria-pressed={l.id === leaf?.id}
										title={l.sub ? `${l.title} · ${l.sub}` : l.title}
										onClick={() => onLeaf(l.id === leaf?.id ? null : l.id)}
									>
										<span className={s.glass}>
											<Glyph l={l} />
										</span>
										<b>{l.title}</b>
										<span className={s.leafMeta}>
											{l.sub && <small>{l.sub}</small>}
											<Bars st={l.st} />
										</span>
									</button>
								</li>
							);
						})}
						{sel?.phase === 'done' && !sel.leaves.length && <li className={s.empty}>Không thấy mục nào · không có nghĩa là an toàn</li>}
					</ul>
				</div>
			</div>
			{aside && (
				<aside className={s.panel} aria-live="polite">
					{aside}
				</aside>
			)}
		</div>
	);
}

function Pane({ tree, sel, leaf, onPick, a, score }: Pick & { a?: Assessment; score?: FlowNode }) {
	const all = tree.flatMap((b) => b.leaves);
	const st = leaf?.st ?? sel?.st;
	const stats = STATS.map((id) => tree.find((b) => b.id === id)).filter((b): b is Branch => !!b).slice(0, 4);
	return (
		<>
			<section className={s.card} aria-live="polite">
				<small className={s.kicker}>
					<Glyph l={leaf ?? sel ?? { icon: 'gauge' }} />
					{leaf ? sel?.title : 'Nhóm đang xem'}
				</small>
				<h4>{leaf?.title ?? sel?.title}</h4>
				<div className={s.meta}>
					{st && (
						<span className={s.pill} data-st={st}>
							{LABEL[st]}
						</span>
					)}
					<span>{leaf ? leaf.sub : `${sel?.leaves.length ?? 0} mục đã kiểm tra`}</span>
					{leaf?.url && (
						<a className={s.explore} href={leaf.url} target="_blank" rel="noopener noreferrer nofollow">
							Mở trang <Icon name="caret-right" />
						</a>
					)}
				</div>
				{leaf?.quote && <blockquote>“{leaf.quote}”</blockquote>}
			</section>
			<section className={cx(s.card, s.rate)}>
				<header>
					<span>Điểm rủi ro</span>
					{score?.phase === 'done' && <i data-sev={score.sev}>{score.note}</i>}
				</header>
				<div className={s.rateRow}>
					<b>{score?.phase === 'done' && score.score != null ? score.score : '··'}</b>
					<small>/100</small>
					<span className={s.spark} aria-hidden="true">
						{all.slice(0, 48).map((l, i) => (
							<i key={i} data-st={l.st} style={{ height: `${18 + WEIGHT[l.st] * 82}%` }} />
						))}
					</span>
				</div>
			</section>
			<div className={s.stats}>
				{stats.map((b) => (
					<button key={b.id} type="button" className={cx(s.stat, b.id === sel?.id && s.sel)} data-st={b.st} onClick={() => onPick(b.id)}>
						<Glyph l={b} />
						<b>{count(b)}</b>
						<small>{b.title}</small>
					</button>
				))}
			</div>
			<section className={s.card}>
				<small className={s.kicker}>
					<Icon name="list-magnifying-glass" />
					Phân tích
				</small>
				<p>{leaf?.note || a?.summary || 'Đang phân tích…'}</p>
			</section>
		</>
	);
}

function Workspace(props: Pick & { nodes: FlowNode[]; a?: Assessment; title?: string; onClose: () => void }) {
	const [zoom, setZoom] = useState(1);
	const [wideDesktop, setWideDesktop] = useState(() => (typeof window !== 'undefined' && !!window.matchMedia?.('(min-width: 901px)').matches));
	const wsRef = useRef<HTMLDivElement>(null);
	const closeBtnRef = useRef<HTMLButtonElement>(null);
	const step = (d: number) => setZoom((z) => Math.min(1.4, Math.max(0.6, Math.round((z + d) * 10) / 10)));

	useEffect(() => {
		const mql = typeof window !== 'undefined' ? window.matchMedia?.('(min-width: 901px)') : undefined;
		if (!mql) return;
		const update = () => setWideDesktop(mql.matches);
		update();
		mql.addEventListener?.('change', update);
		return () => mql.removeEventListener?.('change', update);
	}, []);

	useEffect(() => {
		const prev = document.activeElement as HTMLElement | null;
		closeBtnRef.current?.focus();
		const el = wsRef.current;
		if (!el) return () => prev?.focus?.();
		const selector = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
		const onKeyDown = (e: KeyboardEvent) => {
			if (e.key !== 'Tab') return;
			const isWide = typeof window !== 'undefined' && !!window.matchMedia?.('(min-width: 901px)').matches;
			const containers: Element[] = [el];
			if (isWide) {
				const dock = document.querySelector('[class*="dock"]');
				if (dock) containers.push(dock);
			}
			const seen = new Set<HTMLElement>();
			const focusables: HTMLElement[] = [];
			for (const container of containers) {
				for (const node of container.querySelectorAll<HTMLElement>(selector)) {
					if (!seen.has(node) && node.offsetParent !== null) {
						seen.add(node);
						focusables.push(node);
					}
				}
			}
			focusables.sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
			if (!focusables.length) return;
			const first = focusables[0];
			const last = focusables[focusables.length - 1];
			if (e.shiftKey && document.activeElement === first) {
				e.preventDefault();
				last.focus();
			} else if (!e.shiftKey && document.activeElement === last) {
				e.preventDefault();
				first.focus();
			}
		};
		document.addEventListener('keydown', onKeyDown);
		return () => {
			document.removeEventListener('keydown', onKeyDown);
			prev?.focus?.();
		};
	}, []);

	return (
		<div ref={wsRef} className={s.ws} role="dialog" aria-modal={wideDesktop ? undefined : true} aria-label="Sơ đồ kiểm tra">
			<header className={s.wsBar}>
				<button ref={closeBtnRef} className={s.tool} type="button" aria-label="Quay lại cuộc trò chuyện" title="Quay lại" onClick={props.onClose}>
					<Icon name="arrow-left" />
				</button>
				<b>{props.title ?? 'Sơ đồ kiểm tra'}</b>
				<div className={s.tools}>
					<button className={s.tool} type="button" aria-label="Thu nhỏ" title="Thu nhỏ" onClick={() => step(-0.1)}>
						<Icon name="minus" />
					</button>
					<button className={s.tool} type="button" aria-label="Phóng to" title="Phóng to" onClick={() => step(0.1)}>
						<Icon name="plus" />
					</button>
					<button className={s.tool} type="button" aria-label="Vừa khung" title="Vừa khung" onClick={() => setZoom(1)}>
						<Icon name="corners-out" />
					</button>
				</div>
				<button className={s.tool} type="button" aria-label="Đóng sơ đồ" title="Đóng (Esc)" onClick={props.onClose}>
					<Icon name="x" />
				</button>
			</header>
			<div className={s.wsCanvas}>
				<Tree {...props} zoom={zoom} wide />
			</div>
			<aside className={s.wsPane}>
				<Pane {...props} score={props.nodes.find((n) => n.id === 'score')} />
			</aside>
		</div>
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

export function Pipeline({ nodes, tree, a, title, running, seconds, startFolded = false, onSettled }: Props) {
	const [folded, setFolded] = useState(startFolded);
	const [replays, setReplays] = useState(0);
	const [pick, setPick] = useState<string | null>(null);
	const [leafId, setLeafId] = useState<string | null>(null);
	const [open, setOpen] = useState(false);
	const settled = useRef(onSettled);
	const was = useRef(running);
	settled.current = onSettled;

	const sel = tree.find((b) => b.id === pick) ?? tree.find((b) => b.st === 'hit') ?? tree.find((b) => b.phase === 'run') ?? tree[0];
	const leaf = sel?.leaves.find((l) => l.id === leafId);
	const picks: Pick = {
		tree,
		sel,
		leaf,
		onPick: (id) => {
			setPick(id);
			setLeafId(null);
		},
		onLeaf: setLeafId,
	};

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
		if (!open) return;
		const root = document.documentElement;
		root.dataset.flow = 'open';
		const key = (e: KeyboardEvent) => {
			if (e.key === 'Escape' && !e.defaultPrevented) setOpen(false);
		};
		addEventListener('keydown', key);
		return () => {
			delete root.dataset.flow;
			removeEventListener('keydown', key);
		};
	}, [open]);

	const replay = () => {
		setFolded(false);
		setReplays((n) => n + 1);
	};
	const groups = nodes.filter((n) => n.col === 0);
	const inputs = groups.reduce((n, g) => n + (g.count ?? 1), 0);
	const modules = nodes.length - groups.length;
	const failed = nodes.some((n) => n.id === 'score' && n.st === 'err');
	const target = open ? document.querySelector('[data-main]') : null;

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
							<p>Bấm vào từng nhóm để xem các mục đã kiểm tra. Điểm do code tính, trợ lý chỉ giải thích.</p>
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
							<button className={s.knob} type="button" aria-label="Mở rộng sơ đồ" title="Mở rộng" onClick={() => setOpen(true)}>
								<Icon name="arrows-out-simple" />
							</button>
							<button className={s.knob} type="button" aria-label="Phát lại luồng" title="Phát lại" onClick={replay}>
								<Icon name="arrows-clockwise" />
							</button>
							<button className={cx(s.knob, s.flip)} type="button" aria-label="Thu gọn luồng" title="Thu gọn" onClick={() => setFolded(true)}>
								<Icon name="caret-down" />
							</button>
						</div>
					</header>
					<Tree key={replays} {...picks} nodes={nodes} title={title} aside={<Detail branch={sel} leaf={leaf} />} />
				</div>
			</div>
			{target && createPortal(<Workspace {...picks} nodes={nodes} a={a} title={title} onClose={() => setOpen(false)} />, target)}
		</section>
	);
}
