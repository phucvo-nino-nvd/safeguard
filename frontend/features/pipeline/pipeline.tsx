'use client';

import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '@/components/icon';
import { Logo, StageArt, Art, isStage } from './logo';
import { Typing } from '@/features/thread/markdown';
import { cx } from '@/lib/format';
import { beam } from '@/features/report/verdict-card';
import { buildTree, scoreOf, type Branch, type Leaf, type Run, type Score, type Status } from './graph';
import s from './pipeline.module.css';

const LABEL: Record<Status, string> = { hit: 'Có dấu hiệu', err: 'Lỗi', ok: 'Đã kiểm tra', nomatch: 'Không khớp', off: 'Chưa kiểm tra' };
const FILL: Record<Status, number> = { hit: 1, err: 2, off: 2, nomatch: 3, ok: 3 };
const WEIGHT: Record<Status, number> = { hit: 1, err: 0.7, off: 0.5, nomatch: 0.3, ok: 0.2 };
const STATS = ['score', 'lookup', 'detect', 'intake', 'deep', 'extract'];
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

type Box = { x: number; y: number; w: number; h: number };
type Edge = { key: string; d: string; on: boolean; delay: number; lit?: boolean; end?: [number, number]; color?: string };
type Pick = { run: Run; tree: Branch[]; score: Score; title?: string; sel?: Branch; leaf?: Leaf; onPick: (id: string) => void; onLeaf: (id: string | null) => void };
type Props = { run: Run; title?: string; running: boolean; seconds: number | null; startFolded?: boolean; onSettled?: () => void; open?: boolean; onOpen?: (open: boolean) => void };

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
	l.logo ? <Logo k={l.logo} /> : l.id && isStage(l.id) ? <StageArt id={l.id} /> : <Art icon={l.icon} />;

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
				<Glyph l={branch} />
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

function Tree({ tree, sel, leaf, onPick, onLeaf, score, title, zoom = 1, wide = false, aside }: Pick & { zoom?: number; wide?: boolean; aside?: ReactNode }) {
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
	const ready = score.score != null;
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
			grad = [sb.x + sb.w, sb.x + sb.w + 120];
			const pad = parseFloat(getComputedStyle(els.current.get('leaves')!).paddingLeft) || 0;
			const x0 = list.x + pad;
			const cy = orb ? orb.y + orb.h / 2 : sb.y + sb.h / 2;
			const r = x0 - (orb ? orb.x + orb.w / 2 : sb.x);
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
							<span>{score.phase === 'done' ? <>Điểm <em>{ready ? score.score : '··'}</em> / 100</> : 'Agent đang kết luận…'}</span>
						</div>
						<button type="button" className={cx(s.globe, score.phase === 'run' && s.run)} onClick={() => onLeaf(null)} aria-label={ready ? `Điểm ${score.score}/100, ${score.note}` : 'Đang chấm điểm'}>
							<span className={s.disk} aria-hidden="true" />
							<span className={s.fur} aria-hidden="true" />
							<span className={cx(s.fur, s.fur2)} aria-hidden="true" />
							<span className={s.orb} ref={ref('orb')} />
						</button>
						{score.phase === 'done' && (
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

function Pane({ run, tree, sel, leaf, onPick, score }: Pick) {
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
			<section className={cx(s.card, s.rate)} style={score.score != null ? ({ '--glow': beam(score.score) } as CSSProperties) : undefined}>
				<header>
					<span>Điểm rủi ro</span>
					{score.phase === 'done' && <i data-sev={score.sev}>{score.note}</i>}
				</header>
				<div className={s.rateRow}>
					<b>{score.score ?? '··'}</b>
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
					<StageArt id="analysis" />
					Phân tích
				</small>
				<p>{leaf?.note || run.a?.summary || 'Đang phân tích…'}</p>
			</section>
		</>
	);
}

function Workspace(props: Pick & { onClose: () => void }) {
	const [zoom, setZoom] = useState(1);
	const step = (d: number) => setZoom((z) => Math.min(1.4, Math.max(0.6, Math.round((z + d) * 10) / 10)));
	return (
		<div className={s.ws} role="dialog" aria-label="Sơ đồ kiểm tra">
			<header className={s.wsBar}>
				<button className={s.tool} type="button" aria-label="Quay lại cuộc trò chuyện" title="Quay lại" onClick={props.onClose}>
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
			<div className={s.grip} role="separator" aria-orientation="vertical" aria-label="Kéo để đổi bề rộng khung" onPointerDown={resize} />
			<aside className={s.wsPane}>
				<Pane {...props} />
			</aside>
		</div>
	);
}

function resize(e: React.PointerEvent<HTMLDivElement>) {
	e.preventDefault();
	const el = e.currentTarget;
	const right = el.parentElement!.getBoundingClientRect().right;
	el.setPointerCapture(e.pointerId);
	el.onpointermove = (ev) => document.documentElement.style.setProperty('--pane', `${Math.round(Math.min(Math.max(right - ev.clientX, 320), innerWidth * 0.6))}px`);
	el.onpointerup = () => (el.onpointermove = null);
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

export function Pipeline({ run, title, running, seconds, startFolded = false, onSettled, open = false, onOpen = () => {} }: Props) {
	const tree = buildTree(run);
	const score = scoreOf(run);
	const [folded, setFolded] = useState(startFolded);
	const [replays, setReplays] = useState(0);
	const [pick, setPick] = useState<string | null>(null);
	const [leafId, setLeafId] = useState<string | null>(null);
	const openRef = useRef(open);
	openRef.current = open;
	const settled = useRef(onSettled);
	const was = useRef(running);
	settled.current = onSettled;

	const sel = tree.find((b) => b.id === pick) ?? tree.find((b) => b.st === 'hit') ?? tree.find((b) => b.phase === 'run') ?? tree[0];
	const leaf = sel?.leaves.find((l) => l.id === leafId);
	const picks: Pick = {
		run,
		tree,
		score,
		title,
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
				if (!openRef.current) setFolded(true);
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
		const key = (e: KeyboardEvent) => e.key === 'Escape' && onOpen(false);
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
	const modules = tree.reduce((n, b) => n + b.leaves.length, 0);
	const failed = score.err;
	const target = open ? document.querySelector('[data-main]') : null;

	return (
		<section className={cx(s.flow, folded && s.folded)} aria-label="Luồng kiểm tra">
			<button className={cx(s.sum, failed && s.bad)} type="button" aria-expanded={!folded} onClick={replay}>
				{running ? <Typing /> : <Icon name={failed ? 'warning' : 'check'} />}
				<b>{running ? 'Đang kiểm tra' : failed ? 'Kiểm tra dở dang' : 'Đã kiểm tra'}</b>
				<span>{running ? ` · ${tree.find((b) => b.phase === 'run')?.title ?? 'Chuẩn bị'}…` : ` · ${modules} module${seconds != null ? ` · ${seconds.toFixed(1)}s` : ''}`}</span>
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
								<dd>{run.inputs.length}</dd>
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
							<button className={s.knob} type="button" aria-label="Mở rộng sơ đồ" title="Mở rộng" onClick={() => onOpen(true)}>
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
					<Tree key={replays} {...picks} aside={<Detail branch={sel} leaf={leaf} />} />
				</div>
			</div>
			{target && createPortal(<Workspace {...picks} onClose={() => onOpen(false)} />, target)}
		</section>
	);
}
