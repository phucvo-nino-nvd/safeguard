'use client';

import { useEffect, useRef, useState } from 'react';
import type { OcrBox } from '@/shared/api/client';
import { SEV } from '@/lib/format';
import { worstMark, type Mark } from './highlight';
import s from './report.module.css';

export function Screenshot({ src, boxes, marks }: { src: string; boxes: OcrBox[]; marks: Mark[] }) {
	const [lost, setLost] = useState(false);
	const [activeIdx, setActiveIdx] = useState<number | null>(null);
	const shotRef = useRef<HTMLDivElement>(null);

	useEffect(() => {
		if (activeIdx === null) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === 'Escape') setActiveIdx(null);
		};
		const onClick = (e: MouseEvent) => {
			if (shotRef.current && !shotRef.current.contains(e.target as Node)) {
				setActiveIdx(null);
			}
		};
		document.addEventListener('keydown', onKey);
		document.addEventListener('click', onClick);
		return () => {
			document.removeEventListener('keydown', onKey);
			document.removeEventListener('click', onClick);
		};
	}, [activeIdx]);

	if (lost) return <p className={s.rawText}>Không tải được ảnh bằng chứng.</p>;
	return (
		<div ref={shotRef} className={s.shot}>
			<div className={s.screen}>
				<img src={src} alt="Ảnh chụp bằng chứng" onError={() => setLost(true)} />
				{boxes.map((b, i) => {
					const mark = worstMark(b.text, marks);
					const style = { left: `${b.x * 100}%`, top: `${b.y * 100}%`, width: `${b.w * 100}%`, height: `${b.h * 100}%` };
					if (!mark) return null;
					const sev = mark.sev === 'hit' ? 'Đã đánh dấu' : SEV[mark.sev];
					const isOpen = activeIdx === i;
					return (
						<button
							type="button"
							key={i}
							className={`${s.box} ${s.hot} s-${mark.sev}`}
							style={style}
							aria-expanded={isOpen}
							data-open={isOpen ? 'true' : undefined}
							aria-label={`${sev}: ${b.text}`}
							onClick={() => setActiveIdx(isOpen ? null : i)}
						>
							<em>
								<span>{sev}</span>
							</em>
							<span className={`${s.tip} ${b.x + b.w / 2 > 0.5 ? s.tipRight : ''}`} role="tooltip">
								{b.text}
							</span>
						</button>
					);
				})}
			</div>
		</div>
	);
}
