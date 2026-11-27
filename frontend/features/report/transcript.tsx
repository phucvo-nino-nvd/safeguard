import { chatLines, segments, type Mark } from './highlight';
import s from './report.module.css';

/** OCR transcript as chat bubbles (left = seller), suspicious words underlined by severity. */
export function Transcript({ text, marks }: { text: string | null; marks: Mark[] }) {
	const lines = chatLines(text);
	if (!lines.length) return <div className={`${s.b} ${s.plain} muted`}>(không có chữ)</div>;
	return (
		<>
			{lines.map((line, i) => (
				<div key={i} className={`${s.b} ${s[line.side]}`}>
					{segments(line.content, marks).map((seg, j) =>
						seg.mark ? (
							<mark key={j} className={`${s.mark} s-${seg.mark.sev}`} title={seg.mark.note ? `${seg.mark.title}\nCụm này: ${seg.mark.note}` : seg.mark.title}>
								{seg.text}
							</mark>
						) : (
							seg.text
						),
					)}
				</div>
			))}
		</>
	);
}
