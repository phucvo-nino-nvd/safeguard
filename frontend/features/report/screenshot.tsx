'use client';

import { useState } from 'react';
import type { OcrBox, Severity } from '@/shared/api/client';
import { SEV } from '@/lib/format';
import { worstMark, type Mark } from './highlight';
import s from './report.module.css';

export function Screenshot({ src, boxes, marks }: { src: string; boxes: OcrBox[]; marks: Mark[] }) {
	const [lost, setLost] = useState(false);
	if (lost) return <p className={s.rawText}>Không tải được ảnh này: tệp ảnh không còn trên máy chủ. Phần chữ đã đọc vẫn được dùng để phân tích.</p>;
	return (
		<div className={s.shot}>
			<div className={s.screen}>
				<img src={src} alt="Ảnh chụp bằng chứng" onError={() => setLost(true)} />
				{boxes.map((b, i) => {
					const mark = worstMark(b.text, marks);
					const style = { left: `${b.x * 100}%`, top: `${b.y * 100}%`, width: `${b.w * 100}%`, height: `${b.h * 100}%` };
					if (!mark) return <span key={i} className={s.box} style={style} />;
					const sev = SEV[mark.sev as Severity] ?? mark.sev;
					return (
						<span key={i} className={`${s.box} ${s.hot} s-${mark.sev}`} style={style} tabIndex={0} aria-label={`${sev}: ${mark.title}`}>
							<em>
								<span>{sev}</span>
							</em>
							<span className={`${s.tip} ${b.x + b.w / 2 > 0.5 ? s.tipRight : ''}`} role="tooltip">
								<b>{mark.title}</b>
								{mark.note && <span className={s.note}>Cụm này: {mark.note}</span>}
								{mark.advice && <span className={s.advice}>{mark.advice}</span>}
							</span>
						</span>
					);
				})}
			</div>
		</div>
	);
}
