import { Fragment } from 'react';
import { parse, type Inline } from './md';
import { citationParts, type Sources } from './citations';
import s from './thread.module.css';

export function Markdown({ text, sources }: { text: string; sources: Sources }) {
	const span = (xs: Inline[]) => xs.map((x, i) => {
		if (x.t === 'br') return <br key={i} />;
		const content = citationParts(x.v, sources).map((part, j) => typeof part === 'string' ? part :
			<a key={j} href={part.href} target="_blank" rel="noopener noreferrer">{part.label}</a>);
		const Tag = x.t === 'b' ? 'strong' : x.t === 'i' ? 'em' : x.t === 'code' ? 'code' : Fragment;
		return <Tag key={i}>{content}</Tag>;
	});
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
