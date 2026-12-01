import { Fragment } from 'react';
import { parse, type Inline } from './md';
import s from './thread.module.css';

const span = (xs: Inline[]) =>
	xs.map((x, i) =>
		x.t === 'br' ? <br key={i} /> : x.t === 'b' ? <strong key={i}>{x.v}</strong> : x.t === 'i' ? <em key={i}>{x.v}</em> : x.t === 'code' ? <code key={i}>{x.v}</code> : <Fragment key={i}>{x.v}</Fragment>,
	);

export function Markdown({ text }: { text: string }) {
	return (
		<div className={s.md}>
			{parse(text).map((b, i) => {
				if (b.t === 'h') return b.level <= 2 ? <h3 key={i}>{span(b.text)}</h3> : <h4 key={i}>{span(b.text)}</h4>;
				if (b.t === 'hr') return <hr key={i} />;
				if (b.t === 'code') return <pre key={i}>{b.text}</pre>;
				if (b.t === 'table')
					return (
						<div key={i} className={s.tableWrap}>
							<table>
								<thead>
									<tr>{b.head.map((c, j) => <th key={j}>{span(c)}</th>)}</tr>
								</thead>
								<tbody>
									{b.rows.map((r, j) => (
										<tr key={j}>{r.map((c, k) => <td key={k}>{span(c)}</td>)}</tr>
									))}
								</tbody>
							</table>
						</div>
					);
				if ('items' in b) {
					const items = b.items.map((it, j) => (
						<li key={j}>
							{span(it.text)}
							{it.sub.length > 0 && <ul>{it.sub.map((x, k) => <li key={k}>{span(x)}</li>)}</ul>}
						</li>
					));
					return b.t === 'ol' ? <ol key={i} start={b.start}>{items}</ol> : <ul key={i}>{items}</ul>;
				}
				return (
					<p key={i}>
						{b.lines.map((l, j) => (
							<Fragment key={j}>
								{j > 0 && <br />}
								{span(l)}
							</Fragment>
						))}
					</p>
				);
			})}
		</div>
	);
}

export const Typing = () => <span className={s.typing} />;

export function Status({ text }: { text: string }) {
	return (
		<div className={s.status} role="status">
			<Typing />
			{text}
		</div>
	);
}

export function Reply({ tools = [], text, status }: { tools?: string[]; text?: string; status?: string }) {
	return (
		<>
			{tools.length > 0 && (
				<div className={s.tools}>
					{tools.map((t, i) => (
						<span key={i}>{t}</span>
					))}
				</div>
			)}
			{text && <Markdown text={text} />}
			{status && <Status text={status} />}
		</>
	);
}
