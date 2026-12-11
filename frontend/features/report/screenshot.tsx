'use client';

import { useState } from 'react';
import type { OcrBox } from '@/shared/api/client';
import { segments, type Mark } from './highlight';
import { RiskHighlight } from './risk-highlight';
import s from './report.module.css';

export function Screenshot({ src, boxes, marks }: { src: string; boxes: OcrBox[]; marks: Mark[] }) {
	const [lost, setLost] = useState(false);
	if (lost) return <p className={s.rawText}>Không tải được ảnh bằng chứng.</p>;
	return (
		<div className={s.shot}>
			<div className={s.screen}>
				<img src={src} alt="Ảnh chụp bằng chứng" onError={() => setLost(true)} />
				{boxes.map((b, i) => {
					const matched = segments(b.text, marks).flatMap(segment => segment.marks);
					if (!matched.length) return null;
					const box = { left: `${b.x * 100}%`, top: `${b.y * 100}%`, width: `${b.w * 100}%`, height: `${b.h * 100}%` };
					return <RiskHighlight key={i} text={b.text} marks={matched} box={box} />;
				})}
			</div>
		</div>
	);
}
