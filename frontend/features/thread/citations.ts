import type { Attachment } from '@/shared/api/client';

type Source = { label: string; href: string };
export type Sources = ReadonlyMap<string, Source>;
const CITATION = /\[([a-f\d]{16})\](?:\([^\s)]+\))?/gi;
const KIND: Record<string, string> = { image: 'Ảnh', audio: 'Bản chép lời', eml: 'Email', text: 'Văn bản', url: 'Trang web' };
const UNAVAILABLE = 'Nguồn không có trong vụ việc';

function originalUrl(att: Attachment) {
	// URL attachment names can be truncated. The first line contains the submitted URL.
	const raw = (att.text?.split('\n', 1)[0] || att.filename || '').trim();
	if (!raw || /[\s\\]/.test(raw)) return null;
	const withScheme = /^[\w-]+(?:\.[\w-]+)+([/?#]|$)/.test(raw) ? `https://${raw}` : raw;
	try {
		const url = new URL(withScheme);
		return ['https:', 'http:'].includes(url.protocol) ? url : null;
	} catch {
		return null;
	}
}

export function citationSources(attachments: Attachment[], fileUrl: (id: string, format: 'image' | 'text') => string): Sources {
	const sources = new Map<string, Source>();
	for (const [i, att] of attachments.entries()) {
		if (sources.has(att.artifact_id)) continue;
		const url = att.kind === 'url' ? originalUrl(att) : null;
		if (!url && !att.image && !att.text) continue;
		const label = url?.host || `${KIND[att.kind || ''] || 'Bằng chứng'} ${i + 1}`;
		sources.set(att.artifact_id, { label, href: url?.href || fileUrl(att.id, att.image ? 'image' : 'text') });
	}
	return sources;
}

export function citationParts(text: string, sources: Sources): (string | Source)[] {
	const parts: (string | Source)[] = [];
	let start = 0;
	for (const match of text.matchAll(CITATION)) {
		if (match.index > start) parts.push(text.slice(start, match.index));
		parts.push(sources.get(match[1].toLowerCase()) ?? (/^\d+$/.test(match[1]) ? match[0] : UNAVAILABLE));
		start = match.index + match[0].length;
	}
	if (start < text.length) parts.push(text.slice(start));
	return parts;
}

export function copyWithCitations(text: string, sources: Sources, baseUrl: string): string {
	return citationParts(text, sources).map(part => typeof part === 'string' ? part :
		`${part.label} (${new URL(part.href, baseUrl).href})`).join('');
}
