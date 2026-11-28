'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { createContext, forwardRef, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { Icon } from '@/components/icon';
import { useToast } from '@/components/toast';
import { CallShieldDrawer } from '@/features/call-shield/call-shield';
import { cx, errorText } from '@/lib/format';
import { deleteCase, getStatus, listCases, renameCase, type AssistantStatus, type CaseSummary } from '@/shared/api/client';
import s from './shell.module.css';

type ShellState = {
	cases: CaseSummary[] | null;
	reloadCases: () => void;
	status: AssistantStatus | null;
	reloadStatus: () => void;
	toggleNav: () => void;
	openCallShield: () => void;
};

const ShellContext = createContext<ShellState>({
	cases: null,
	reloadCases: () => {},
	status: null,
	reloadStatus: () => {},
	toggleNav: () => {},
	openCallShield: () => {},
});
export const useShell = () => useContext(ShellContext);

export function Shell({ children }: { children: ReactNode }) {
	const path = usePathname();
	const router = useRouter();
	const toast = useToast();
	const [cases, setCases] = useState<CaseSummary[] | null>(null);
	const [status, setStatus] = useState<AssistantStatus | null>(null);
	const [nav, setNav] = useState(false);
	const [collapsed, setCollapsed] = useState(false);
	const [shieldOpen, setShieldOpen] = useState(false);
	const [find, setFind] = useState('');
	const [menu, setMenu] = useState<string | null>(null);
	const [mac, setMac] = useState(false);
	const findRef = useRef<HTMLInputElement>(null);

	const reloadCases = useCallback(() => {
		listCases().then(setCases, (e) => toast(errorText(e)));
	}, [toast]);
	const reloadStatus = useCallback(() => {
		getStatus().then(setStatus, () => setStatus({ available: false }));
	}, []);
	const toggleNav = useCallback(() => {
		if (matchMedia('(max-width: 820px)').matches) setNav((n) => !n);
		else setCollapsed((c) => !c);
	}, []);
	const openCallShield = useCallback(() => setShieldOpen(true), []);
	const handleRecordCta = useCallback(() => {
		setShieldOpen(false);
		const focusEvidence = () => {
			(document.querySelector('textarea[aria-label="Bằng chứng"]') as HTMLTextAreaElement | null)?.focus();
		};
		if (path !== '/' && !path.startsWith('/case/')) {
			router.push('/');
			setTimeout(focusEvidence, 150);
		} else {
			requestAnimationFrame(focusEvidence);
		}
	}, [path, router]);

	useEffect(() => {
		reloadCases();
		reloadStatus();
	}, [reloadCases, reloadStatus]);
	useEffect(() => setNav(false), [path]);
	useEffect(() => {
		setMac(/Mac|iPhone|iPad/.test(navigator.platform));
		const key = (e: KeyboardEvent) => {
			if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
				e.preventDefault();
				setNav(true);
				findRef.current?.focus();
			}
		};
		const click = (e: MouseEvent) => {
			if (!(e.target as Element).closest?.('[data-case-menu]')) setMenu(null);
		};
		document.addEventListener('keydown', key);
		document.addEventListener('click', click);
		return () => {
			document.removeEventListener('keydown', key);
			document.removeEventListener('click', click);
		};
	}, []);

	const rename = async (c: CaseSummary) => {
		setMenu(null);
		const title = prompt('Đổi tên vụ', c.title)?.trim();
		if (!title || title === c.title) return;
		try {
			await renameCase(c.id, title);
			reloadCases();
		} catch (e) {
			toast(errorText(e));
		}
	};
	const remove = async (c: CaseSummary) => {
		setMenu(null);
		if (!confirm(`Xoá “${c.title}” cùng toàn bộ bằng chứng?`)) return;
		try {
			await deleteCase(c.id);
			reloadCases();
			if (path === `/case/${c.id}`) router.push('/');
		} catch (e) {
			toast(errorText(e));
		}
	};

	const q = find.trim().toLowerCase();
	const shown = cases?.filter((c) => !q || (c.title || '').toLowerCase().includes(q));

	return (
		<ShellContext.Provider value={{ cases, reloadCases, status, reloadStatus, toggleNav, openCallShield }}>
			<div className={cx(s.app, nav && s.nav, collapsed && s.collapsed)}>
				<aside className={s.side} aria-label="Điều hướng">
					<div className={s.sideTop}>
						<Link className={s.brand} href="/" aria-label="SafeGuard, vụ mới">
							<img src="/favicon.svg" alt="" />
						</Link>
						<button className={s.ib} type="button" aria-label="Thu gọn thanh bên" title="Thu gọn thanh bên" onClick={toggleNav}>
							<Icon name="sidebar-simple" />
						</button>
					</div>
					<label className={s.search}>
						<Icon name="magnifying-glass" />
						<input ref={findRef} value={find} onChange={(e) => setFind(e.target.value)} placeholder="Tìm vụ…" aria-label="Tìm vụ" aria-keyshortcuts="Control+K Meta+K" />
						<kbd>{mac ? '⌘' : 'Ctrl'}</kbd>
						<kbd>K</kbd>
					</label>
					<nav className={s.sideScroll}>
						<div className={s.grp}>
							<h2>Kiểm tra</h2>
							<Link className={s.si} href="/" aria-current={path === '/' ? 'page' : undefined}>
								<Icon name="note-pencil" />
								Vụ mới
							</Link>
						</div>
						<div className={s.grp}>
							<h2>Các vụ</h2>
							{shown && !shown.length && <p className={s.empty}>{q ? 'Không có vụ nào khớp.' : 'Chưa có vụ nào.'}</p>}
							{!!shown?.length && (
								<ul>
									{shown.map((c) => (
										<li key={c.id} className={s.crow} data-case-menu>
											<Link className={s.case} href={`/case/${c.id}`} aria-current={path === `/case/${c.id}` ? 'page' : undefined} title={c.title}>
												<span>{c.title || 'Vụ chưa đặt tên'}</span>
											</Link>
											<button
												className={s.more}
												type="button"
												aria-label={`Tuỳ chọn cho ${c.title}`}
												aria-haspopup="menu"
												aria-expanded={menu === c.id}
												onClick={() => setMenu(menu === c.id ? null : c.id)}
											>
												<Icon name="dots-three" />
											</button>
											{menu === c.id && (
												<div className={s.pop} role="menu">
													<button type="button" role="menuitem" onClick={() => rename(c)}>
														<Icon name="pencil-simple" />
														Đổi tên
													</button>
													<button type="button" role="menuitem" className={s.danger} onClick={() => remove(c)}>
														<Icon name="trash" />
														Xoá
													</button>
												</div>
											)}
										</li>
									))}
								</ul>
							)}
						</div>
						<div className={s.grp}>
							<h2>Hệ thống</h2>
							<Link className={s.si} href="/privacy" aria-current={path === '/privacy' ? 'page' : undefined}>
								<Icon name="shield-check" />
								Quyền riêng tư
								<Icon name="caret-right" className={s.chev} />
							</Link>
							<Link className={s.si} href="/settings" aria-current={path === '/settings' ? 'page' : undefined}>
								<Icon name="gear-six" />
								Cài đặt
								<Icon name="caret-right" className={s.chev} />
							</Link>
						</div>
					</nav>
					<div className={s.sideFoot}>
						<div className={s.user}>
							<span className={s.av}>B</span>
							<span>
								<b>Bạn</b>
								<small>Dữ liệu lưu trên máy này</small>
							</span>
						</div>
					</div>
				</aside>
				<button className={s.scrim} type="button" aria-label="Đóng thanh bên" tabIndex={-1} onClick={() => setNav(false)} />
				<main className={s.main}>{children}</main>
				<CallShieldDrawer open={shieldOpen} onClose={() => setShieldOpen(false)} onRecordCta={handleRecordCta} />
			</div>
		</ShellContext.Provider>
	);
}

export function Header({ pill, exportHref }: { pill?: ReactNode; exportHref?: string }) {
	const { toggleNav, openCallShield } = useShell();
	return (
		<header className={s.head}>
			<button className={cx(s.ib, s.menu)} type="button" aria-label="Mở thanh bên" onClick={toggleNav}>
				<Icon name="list" />
			</button>
			<span className={s.title}>SafeGuard</span>
			{pill}
			<span className={s.gap} />
			<button className={s.shieldBtn} type="button" onClick={openCallShield} title="Mở ngay lá chắn 0ms khi đang bị gọi thúc chuyển cọc">
				<Icon name="phone-call" />
				<span>Đang bị gọi hối cọc!</span>
			</button>
			{exportHref && (
				<a className={s.share} href={exportHref} target="_blank" rel="noopener" title="Mở bản tĩnh để in hoặc lưu">
					<Icon name="export" />
					<span>Xuất báo cáo</span>
				</a>
			)}
		</header>
	);
}

export const Stage = forwardRef<HTMLDivElement, { children: ReactNode }>(function Stage({ children }, ref) {
	return (
		<div className={s.stage} ref={ref}>
			{children}
		</div>
	);
});

export function Dock({ children }: { children?: ReactNode }) {
	return <div className={s.dock}>{children}</div>;
}

export function Foot() {
	return <p className={s.foot}>SafeGuard có thể sai. Điểm thấp không có nghĩa là giao dịch an toàn.</p>;
}
