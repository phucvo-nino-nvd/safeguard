'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import s from './topbar.module.css';

const NAV = [
	{ href: '/history', label: 'Lịch sử' },
	{ href: '/assistant', label: 'Trợ lý' },
	{ href: '/settings', label: 'Cài đặt' },
];

export function Topbar() {
	const path = usePathname();
	return (
		<header className={s.top}>
			<Link className={s.brand} href="/check">
				{/* eslint-disable-next-line @next/next/no-img-element */}
				<img className={s.mark} src="/favicon.svg" alt="" />
				<span className={s.name}>SAFEGUARD</span>
			</Link>
			<nav className={s.nav}>
				{NAV.map((n) => (
					<Link key={n.href} href={n.href} className={path === n.href ? s.on : undefined}>
						{n.label}
					</Link>
				))}
			</nav>
		</header>
	);
}
