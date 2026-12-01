'use client';

import { SignIn, SignUp } from '@clerk/nextjs';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import s from './auth.module.css';
import { Beam } from './beam';

const appearance = {
	variables: { borderRadius: '12px', colorBackground: '#0b1819', colorInputBackground: '#ffffff08' },
	elements: {
		rootBox: { width: '100%', maxWidth: '400px' },
		cardBox: { width: '100%', borderRadius: '20px', border: '1px solid #ffffff14', boxShadow: 'inset 0 1px 0 #ffffff17, 0 24px 48px -24px #000', backdropFilter: 'blur(14px)' },
		card: { background: 'linear-gradient(180deg, #ffffff0f, #ffffff05 60%, #ffffff03), #0b1819cc', boxShadow: 'none', padding: '32px 28px 26px' },
		headerTitle: { fontSize: '22px', fontWeight: 500, letterSpacing: '-0.01em' },
		headerSubtitle: { color: '#a7b5b8' },
		socialButtonsBlockButton: { borderRadius: '999px', border: '1px solid #ffffff14', background: 'radial-gradient(120% 120% at 30% 15%, #ffffff12, #ffffff03 60%)', boxShadow: 'inset 0 1px 0 #ffffff17', height: '40px' },
		socialButtonsProviderIcon__github: { filter: 'invert(1)' },
		dividerLine: { background: '#ffffff14' },
		dividerText: { color: '#7f9295' },
		formFieldLabel: { color: '#cfe2e4', fontWeight: 500 },
		formFieldInput: { borderRadius: '12px', border: '1px solid #ffffff14', background: '#ffffff08', height: '42px', boxShadow: 'inset 0 1px 2px #0006' },
		formButtonPrimary: { height: '42px', borderRadius: '999px', color: '#000', fontWeight: 600, background: 'linear-gradient(180deg, #fff, #dcdcdc)', boxShadow: 'inset 0 -1px 0 #0000001f, 0 6px 16px -6px #ffffff40', '&:hover': { background: 'linear-gradient(180deg, #fff, #e8e8e8)' } },
		footer: { background: 'transparent', borderTop: '1px solid #ffffff10' },
	},
};

export function AuthShell({ mode }: { mode: 'in' | 'up' }) {
	const path = usePathname();
	const router = useRouter();
	const [open, setOpen] = useState(false);
	const shown = open || path !== '/sign-in';
	useEffect(() => {
		if (!shown) return;
		const key = (e: KeyboardEvent) => {
			if (e.key !== 'Escape') return;
			setOpen(false);
			if (path !== '/sign-in') router.push('/sign-in');
		};
		addEventListener('keydown', key);
		return () => removeEventListener('keydown', key);
	}, [shown, path, router]);
	const close = () => {
		setOpen(false);
		if (path !== '/sign-in') router.push('/sign-in');
	};

	return (
		<div className={s.screen}>
			<div className={s.panel}>
				<Beam className={s.art} />
				<header className={s.top}>
					<span className={s.brand}>
						<img src="/favicon.svg" alt="" />
						SafeGuard
					</span>
				</header>
				<main className={s.hero}>
					<h1>
						Kiểm tra trước,
						<br />
						chuyển tiền sau.
					</h1>
					<p>Gửi tin nhắn, ảnh chụp hay link mà người bán đưa cho bạn. SafeGuard tra thêm thông tin bên ngoài rồi cho bạn biết khả năng bị lừa cao đến đâu.</p>
					<div className={s.cta}>
						<button type="button" className={s.primary} onClick={() => setOpen(true)}>
							Đăng nhập
						</button>
					</div>
				</main>
			</div>
			{shown && (
				<div className={s.modal} role="dialog" aria-modal="true" aria-label={mode === 'in' ? 'Đăng nhập' : 'Đăng ký'} onClick={(e) => e.target === e.currentTarget && close()}>
					{mode === 'in' ? <SignIn appearance={appearance} /> : <SignUp appearance={appearance} />}
				</div>
			)}
		</div>
	);
}
