'use client';

import { useEffect, useState } from 'react';
import { Icon } from '@/components/icon';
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
const running = new Set<string>();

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
	const checks = a.checks ?? [];
	const done = checks.some((c) => c.check === 'deep_probe');
	const seedable = checks.some((c) => c.kind === 'domain' || c.kind === 'link');
	const [nodes, setNodes] = useState<Probe[] | null>(null);
	const [state, setState] = useState<'idle' | 'run' | 'err'>('idle');
	const [err, setErr] = useState('');

	const run = async () => {
		if (running.has(caseId)) return;
		running.add(caseId);
		setState('run');
		try {
			setNodes((await explore(caseId)).nodes);
			onAssess(await assess(caseId));
			setState('idle');
		} catch (e) {
			setErr(errorText(e));
			setState('err');
		} finally {
			running.delete(caseId);
		}
	};

	useEffect(() => {
		if (done) getExplore(caseId).then((r) => setNodes(r.nodes)).catch(() => setNodes([]));
		else if (seedable) void run();
	}, [caseId, done, seedable]);

	if (!done && !seedable) return null;
	const list = nodes ?? [];
	const kids = (p: Probe) => list.filter((n) => n.parent === p.value && n.depth === p.depth + 1);
	const roots = list.filter((n) => n.depth === 0);
	const hits = list.filter((n) => n.status === 'hit').length;
	return (
		<section className={s.deep} aria-label="Điều tra sâu">
			<header>
				<b>Điều tra sâu</b>
				<small>
					{state === 'run'
						? 'Đang lần theo các link và ảnh, đọc nội dung và bình luận…'
						: list.length
							? `Đã kiểm tra ${list.length} trang và ảnh · ${hits} đáng ngờ`
							: 'Không có link nào để lần theo'}
				</small>
				{state !== 'run' && (
					<button type="button" onClick={() => void run()}>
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
