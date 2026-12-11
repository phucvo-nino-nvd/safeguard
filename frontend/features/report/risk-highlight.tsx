'use client';

import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties } from 'react';
import { createPortal } from 'react-dom';
import { SEV } from '@/lib/format';
import { distinctSignals, type Mark } from './highlight';
import s from './report.module.css';

export function RiskHighlight({ text, marks, box }: { text: string; marks: Mark[]; box?: CSSProperties }) {
	const signals = distinctSignals(marks);
	const severity = signals[0].sev;
	const label = severity === 'hit' ? 'Đã đánh dấu' : SEV[severity];
	const id = useId();
	const trigger = useRef<HTMLButtonElement>(null);
	const tip = useRef<HTMLSpanElement>(null);
	const closeTimer = useRef<ReturnType<typeof setTimeout>>();
	const [mode, setMode] = useState<'peek' | 'pinned' | null>(null);
	const open = mode !== null;
	const stay = () => clearTimeout(closeTimer.current);
	const leave = () => {
		stay();
		if (!trigger.current?.matches(':focus-visible')) {
			closeTimer.current = setTimeout(() => setMode(current => current === 'peek' ? null : current), 150);
		}
	};

	useLayoutEffect(() => {
		if (!open) return;
		const place = () => {
			if (!tip.current || !trigger.current) return;
			const anchor = trigger.current.getBoundingClientRect();
			const { width, height } = tip.current.getBoundingClientRect();
			const below = anchor.bottom + height <= window.innerHeight - 8;
			tip.current.style.left = Math.max(8, Math.min(anchor.left, window.innerWidth - width - 8)) + 'px';
			tip.current.style.top = Math.max(8, Math.min(below ? anchor.bottom : anchor.top - height, window.innerHeight - height - 8)) + 'px';
		};
		place();
		window.addEventListener('resize', place);
		document.addEventListener('scroll', place, true);
		return () => {
			window.removeEventListener('resize', place);
			document.removeEventListener('scroll', place, true);
		};
	}, [open]);

	useEffect(() => {
		if (!open) return;
		const dismiss = (e: PointerEvent) => {
			if (!trigger.current?.contains(e.target as Node) && !tip.current?.contains(e.target as Node)) setMode(null);
		};
		const escape = (e: KeyboardEvent) => { if (e.key === 'Escape') setMode(null); };
		document.addEventListener('pointerdown', dismiss);
		document.addEventListener('keydown', escape);
		return () => {
			clearTimeout(closeTimer.current);
			document.removeEventListener('pointerdown', dismiss);
			document.removeEventListener('keydown', escape);
		};
	}, [open]);

	return (
		<span onPointerLeave={leave}>
			<button ref={trigger} type="button" style={box} className={`${box ? s.box : s.markButton} s-${severity}`}
				aria-label={box ? text : undefined} aria-expanded={open} aria-describedby={open ? id : undefined}
				onPointerEnter={e => {
					stay();
					if (e.pointerType !== 'touch') setMode(current => current ?? 'peek');
				}}
				onFocus={() => setMode(current => current ?? 'peek')} onBlur={() => setMode(null)}
				onClick={() => setMode(current => current === 'pinned' ? null : 'pinned')}>
				{box ? <em><span>{label}</span></em> : <mark>{text}</mark>}
			</button>
			{open && createPortal(
				<span ref={tip} id={id} role="tooltip" className={s.tip} onPointerEnter={stay}>
					{signals.map(m => (
						<span key={m.text} className={s.signal}>
							<b className={`s-${m.sev}`}>{m.sev === 'hit' ? 'Đã đánh dấu' : SEV[m.sev]}</b>
							<span>{m.text}</span>
						</span>
					))}
				</span>, document.body)}
		</span>
	);
}
