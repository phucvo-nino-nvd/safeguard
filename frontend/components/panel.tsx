import type { ReactNode } from 'react';
import s from './panel.module.css';

/** A Scop3 window: red title bar + body. */
export function Panel({ title, children }: { title: string; children: ReactNode }) {
	return (
		<section className={s.panel}>
			<div className={s.bar}>
				<span>{title}</span>
			</div>
			<div className={s.body}>{children}</div>
		</section>
	);
}

export function Chip({ sev, children }: { sev: string; children: ReactNode }) {
	return <span className={`chip s-${sev}`}>{children}</span>;
}
