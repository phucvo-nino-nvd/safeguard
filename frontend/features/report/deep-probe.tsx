'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { useShell } from '@/features/shell/shell';
import { assess, explore, getExplore, type Assessment, type Probe } from '@/shared/api/client';
import { errorText } from '@/lib/format';
import s from './report.module.css';

const CATEGORY: Record<string, string> = {
	shop: 'Trang bán hàng',
	marketplace_listing: 'Tin rao trên sàn',
	social_post: 'Bài mạng xã hội',
	gambling: 'Trang cờ bạc',
	ads: 'Trang quảng cáo',
	phishing_login: 'Trang đăng nhập giả',
	investment_scam: 'Mời đầu tư',
	adult: 'Nội dung người lớn',
	news: 'Trang tin tức',
	other: 'Trang khác',
};
const STATE: Record<Probe['status'], string> = { hit: 'đáng ngờ', ok: 'chưa thấy vấn đề', not_checked: 'chưa đọc được', tool_error: 'lỗi' };
const inflight = new Map<string, Promise<Probe[]>>();

const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : []);

const short = (url: string) => {
	try {
		const u = new URL(url);
		const path = u.pathname === '/' ? '' : u.pathname;
		return u.hostname.replace(/^www\./, '') + (path.length > 32 ? `${path.slice(0, 32)}…` : path);
	} catch {
		return url;
	}
};

function Node({ node, kids }: { node: Probe; kids: (p: Probe) => Probe[] }) {
	const r = node.review;
	const children = kids(node);
	const oneStar = strList(r?.one_star);
	const redFlags = strList(r?.red_flags);
	const authFlags = strList(node.vision?.authenticity_flags);
	const signs = strList(node.signs);
	const reversePages = Array.isArray(node.reverse?.pages) ? node.reverse.pages : [];
	return (
		<li className={s.probe} data-st={node.status}>
			<div className={s.probeHead}>
				<Icon name={node.kind === 'url' ? 'link' : 'image'} />
				<a href={node.value} target="_blank" rel="noopener noreferrer nofollow" title={node.value}>
					{short(node.value)}
				</a>
				<span className={s.chip} data-st={node.status}>
					{r ? `${CATEGORY[r.category] ?? r.category} · ` : ''}
					{STATE[node.status]}
				</span>
			</div>
			{r?.summary && <p>{r.summary}</p>}
			{!!r?.complaints && <p className={s.probeBad}>{r.complaints} bình luận tố lừa đảo, không nhận hàng hoặc hàng giả.</p>}
			{oneStar.length > 0 && (
				<ul className={s.quotes}>
					{oneStar.map((q, i) => (
						<li key={`${i}-${q}`}>“{q}”</li>
					))}
				</ul>
			)}
			{redFlags.length > 0 && <p className={s.probeDim}>Điểm đáng ngờ: {redFlags.join('; ')}</p>}
			{(node.vision?.item_detected || node.vision?.condition_summary) && (
				<p>
					{node.vision.item_detected ? `${node.vision.item_detected}${node.vision.condition_summary ? ' — ' : ''}` : ''}
					{node.vision.condition_summary ?? ''}
				</p>
			)}
			{authFlags.length > 0 && <p className={s.probeBad}>Dấu hiệu ảnh (AI Vision): {authFlags.join('; ')}</p>}
			{signs.length > 0 && <p className={s.probeDim}>Dấu hiệu: {signs.join('; ')}</p>}
			{node.reverse?.status === 'hit' && <p className={s.probeBad}>Ảnh này đã xuất hiện trên {reversePages.length || 'nhiều'} trang khác.</p>}
			{node.detail && node.status !== 'ok' && <p className={s.probeDim}>{node.detail}</p>}
			{children.length > 0 && (
				<ul className={s.probeKids}>
					{children.map((c, i) => (
						<Node key={`${c.depth}-${c.value}-${i}`} node={c} kids={kids} />
					))}
				</ul>
			)}
		</li>
	);
}

export function DeepProbe({ caseId, a, onAssess }: { caseId: string; a: Assessment; onAssess: (a: Assessment) => void }) {
	const { status } = useShell();
	const statusReady = status !== null;
	const allowProbe = !!status?.permissions?.allow_network && status?.permissions?.allow_web_fetch !== false;
	const checks = a.checks ?? [];
	const done = checks.some((c) => c.check === 'deep_probe');
	const seedable = checks.some((c) => c.kind === 'domain' || c.kind === 'link');
	const [nodes, setNodes] = useState<Probe[] | null>(null);
	const [expired, setExpired] = useState(false);
	const [state, setState] = useState<'idle' | 'load' | 'run' | 'err'>('idle');
	const [err, setErr] = useState('');
	const mounted = useRef(true);
	const autoRefreshedFor = useRef<string | null>(null);
	const onAssessRef = useRef(onAssess);
	onAssessRef.current = onAssess;

	useEffect(() => {
		mounted.current = true;
		return () => {
			mounted.current = false;
		};
	}, []);

	const run = useCallback(async () => {
		if (!allowProbe) return;
		let p = inflight.get(caseId);
		if (!p) {
			p = explore(caseId)
				.then((r) => r.nodes)
				.finally(() => {
					inflight.delete(caseId);
				});
			inflight.set(caseId, p);
		}
		setExpired(false);
		setErr('');
		setState('run');
		try {
			const nextNodes = await p;
			if (!mounted.current) return;
			setNodes(nextNodes);
			const nextAssess = await assess(caseId);
			if (!mounted.current) return;
			onAssessRef.current(nextAssess);
			setState('idle');
		} catch (e) {
			if (!mounted.current) return;
			setErr(errorText(e));
			setState('err');
		}
	}, [allowProbe, caseId]);

	useEffect(() => {
		if (!done && !seedable) return;
		if (done) {
			let active = true;
			setExpired(false);
			setErr('');
			setState('load');
			getExplore(caseId)
				.then((r) => {
					if (!active || !mounted.current) return;
					if (r.fresh) {
						setExpired(false);
						setNodes(r.nodes);
						setState('idle');
						return;
					}
					setNodes([]);
					if (!statusReady) {
						setExpired(false);
						setState('idle');
						return;
					}
					if (allowProbe && seedable && autoRefreshedFor.current !== caseId) {
						autoRefreshedFor.current = caseId;
						setExpired(false);
						void run();
						return;
					}
					setExpired(true);
					setState('idle');
				})
				.catch((e) => {
					if (!active || !mounted.current) return;
					setErr(errorText(e));
					setState('err');
				});
			return () => {
				active = false;
			};
		}
		if (!statusReady || !allowProbe) return;
		void run();
	}, [caseId, done, seedable, statusReady, allowProbe, run]);

	if (!done && !seedable) return null;
	const list = nodes ?? [];
	const kids = (p: Probe) => list.filter((n) => n.parent === p.value && n.depth === p.depth + 1);
	const roots = list.filter((n) => n.depth === 0);
	const hits = list.filter((n) => n.status === 'hit').length;
	const checked = list.filter((n) => n.status === 'hit' || n.status === 'ok').length;
	const offlineNotice = statusReady && !allowProbe;
	return (
		<section className={s.deep} aria-label="Điều tra sâu">
			<header>
				<b>Điều tra sâu</b>
				<small>
					{state === 'run'
						? 'Đang lần theo các link và ảnh, đọc nội dung và bình luận…'
						: state === 'load'
							? 'Đang tải kết quả điều tra sâu…'
							: state === 'err'
								? 'Không tải được kết quả điều tra sâu'
								: expired && !list.length
									? 'Kết quả điều tra sâu trước đó đã hết hạn — bật mạng để chạy lại.'
									: offlineNotice && !list.length
										? 'Đang tắt kết nối mạng hoặc quyền đọc trang web — bật trong Cài đặt để chạy Điều tra sâu'
										: !statusReady && !list.length
											? 'Đang kiểm tra kết nối mạng…'
											: list.length
												? checked < list.length
													? `Đã đọc ${checked}/${list.length} trang và ảnh · ${hits} đáng ngờ`
													: `Đã kiểm tra ${list.length} trang và ảnh · ${hits} đáng ngờ`
												: 'Không có link nào để lần theo'}
				</small>
				{state !== 'run' && state !== 'load' && (
					<button
						type="button"
						disabled={!statusReady || !allowProbe}
						title={offlineNotice ? 'Bật kết nối mạng và quyền đọc trang web trong Cài đặt để chạy Điều tra sâu' : undefined}
						onClick={() => void run()}
					>
						Chạy lại
					</button>
				)}
			</header>
			{state === 'err' && <p className={s.probeBad}>Không chạy được: {err}</p>}
			{roots.length > 0 && (
				<ul className={s.probeTree}>
					{roots.map((n, i) => (
						<Node key={`${n.depth}-${n.value}-${i}`} node={n} kids={kids} />
					))}
				</ul>
			)}
		</section>
	);
}
