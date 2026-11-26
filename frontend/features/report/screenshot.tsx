import type { OcrBox, Severity } from '@/shared/api/client';
import { SEV } from '@/lib/format';
import { worstMark, type Mark } from './highlight';
import s from './report.module.css';

export function Screenshot({ src, boxes, marks }: { src: string; boxes: OcrBox[]; marks: Mark[] }) {
	return (
		<div className={s.shot}>
			<img src={src} alt="Ảnh chụp bằng chứng" />
			{boxes.map((b, i) => {
				const mark = worstMark(b.text, marks);
				return (
					<span
						key={i}
						className={mark ? `${s.box} ${s.hot} s-${mark.sev}` : s.box}
						style={{ left: `${b.x * 100}%`, top: `${b.y * 100}%`, width: `${b.w * 100}%`, height: `${b.h * 100}%` }}
						title={mark ? `${mark.title} — ${b.text}` : b.text}
					>
						{mark && <em>{SEV[mark.sev as Severity] ?? mark.sev}</em>}
					</span>
				);
			})}
		</div>
	);
}
