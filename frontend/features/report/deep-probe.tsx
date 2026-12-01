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
			{!!r?.one_star?.length && (
				<ul className={s.quotes}>
					{r.one_star.map((q) => (
						<li key={q}>“{q}”</li>
					))}
				</ul>
			)}
			{!!r?.red_flags?.length && <p className={s.probeDim}>Điểm đáng ngờ: {r.red_flags.join('; ')}</p>}
			{node.vision?.summary && (
				<p>
					{node.vision.condition ? `[${node.vision.condition}] ` : ''}
					{node.vision.summary}
				</p>
			)}
			{!!node.vision?.authenticity_flags?.length && <p className={s.probeBad}>Dấu hiệu ảnh (AI Vision): {node.vision.authenticity_flags.join('; ')}</p>}
			{!!node.signs?.length && <p className={s.probeDim}>Dấu hiệu: {node.signs.join('; ')}</p>}
			{node.reverse?.status === 'hit' && <p className={s.probeBad}>Ảnh này đã xuất hiện trên {node.reverse.pages.length || 'nhiều'} trang khác.</p>}
			{node.detail && node.status !== 'ok' && <p className={s.probeDim}>{node.detail}</p>}
			{children.length > 0 && (
				<ul className={s.probeKids}>
					{children.map((c) => (
						<Node key={c.value} node={c} kids={kids} />
					))}
				</ul>
			)}
		</li>
	);
}

export function DeepProbe({ caseId, a, onAssess }: { caseId: string; a: Assessment; onAssess: (a: Assessment) => void }) {
	const { status } = useShell();
	const statusReady = status !== null;
	const allowNetwork = !!status?.permissions?.allow_network;
	const checks = a.checks ?? [];
	const done = checks.some((c) => c.check === 'deep_probe');
	const seedable = checks.some((c) => c.kind === 'domain' || c.kind === 'link');
	const [nodes, setNodes] = useState<Probe[] | null>(null);
	const [state, setState] = useState<'idle' | 'load' | 'run' | 'err'>('idle');
	const [err, setErr] = useState('');
	const mounted = useRef(true);
	const onAssessRef = useRef(onAssess);
	onAssessRef.current = onAssess;

	useEffect(() => {
		mounted.current = true;
		return () => {
			mounted.current = false;
		};
	}, []);

	const run = useCallback(async () => {
		if (!allowNetwork) return;
		let p = inflight.get(caseId);
		if (!p) {
			p = explore(caseId)
				.then((r) => r.nodes)
				.finally(() => {
					inflight.delete(caseId);
				});
			inflight.set(caseId, p);
		}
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
	}, [allowNetwork, caseId]);

	useEffect(() => {
		if (!done && !seedable) return;
		if (done) {
			let active = true;
			setErr('');
			setState('load');
			getExplore(caseId)
				.then((r) => {
					if (!active || !mounted.current) return;
					setNodes(r.nodes);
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
		if (!statusReady || !allowNetwork) return;
		void run();
	}, [caseId, done, seedable, statusReady, allowNetwork, run]);

	if (!done && !seedable) return null;
	const list = nodes ?? [];
	const kids = (p: Probe) => list.filter((n) => n.parent === p.value && n.depth === p.depth + 1);
	const roots = list.filter((n) => n.depth === 0);
	const hits = list.filter((n) => n.status === 'hit').length;
	const offlineNotice = statusReady && !allowNetwork;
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
								: offlineNotice && !list.length
									? 'Đang tắt kết nối mạng — bật mạng để chạy Điều tra sâu'
									: !statusReady && !done
										? 'Đang kiểm tra kết nối mạng…'
										: list.length
											? `Đã kiểm tra ${list.length} trang và ảnh · ${hits} đáng ngờ`
											: 'Không có link nào để lần theo'}
				</small>
				{state !== 'run' && state !== 'load' && (
					<button
						type="button"
						disabled={!statusReady || !allowNetwork}
						title={offlineNotice ? 'Bật mạng để chạy Điều tra sâu' : undefined}
						onClick={() => void run()}
					>
						Chạy lại
					</button>
				)}
			</header>
			{state === 'err' && <p className={s.probeBad}>Không chạy được: {err}</p>}
			{roots.length > 0 && (
				<ul className={s.probeTree}>
					{roots.map((n) => (
						<Node key={n.value} node={n} kids={kids} />
					))}
				</ul>
			)}
		</section>
	);
}
