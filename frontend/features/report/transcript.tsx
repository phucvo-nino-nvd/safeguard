import { chatLines, segments, type Mark } from './highlight';
import { RiskHighlight } from './risk-highlight';
import s from './report.module.css';

export function Marked({ text, marks }: { text: string; marks: Mark[] }) {
	return (
		<>
			{segments(text, marks).map((seg, j) =>
				seg.marks.length ? (
					<RiskHighlight key={j} text={seg.text} marks={seg.marks} />
				) : (
					seg.text
				),
			)}
		</>
	);
}

/** OCR transcript as chat bubbles (left = seller), suspicious words underlined by severity. */
export function Transcript({ text, marks }: { text: string | null; marks: Mark[] }) {
	const lines = chatLines(text);
	if (!lines.length) return <div className={`${s.b} ${s.plain} muted`}>(không có chữ)</div>;
	return (
		<>
			{lines.map((line, i) => (
				<div key={i} className={`${s.b} ${s[line.side]}`}>
					<Marked text={line.content} marks={marks} />
				</div>
			))}
		</>
	);
}
