import { test } from 'node:test';
import assert from 'node:assert/strict';
import { citationParts, citationSources, copyWithCitations } from './citations.ts';
import { inline } from './md.ts';

const link = 'https://www.chotot.com/tin-dang?ref=' + 'a'.repeat(220);
const sources = citationSources([
	{ id: 'page', artifact_id: 'ce4d84390527eee5', kind: 'url', filename: link.slice(0, 200), text: link + '\nGóp 0đ' },
	{ id: 'photo', artifact_id: '1a769f9afae5815d', kind: 'image', filename: 'chat.png', text: null, image: true },
	{ id: 'chat', artifact_id: 'de9debe0aedaabdb', kind: 'text', filename: 'pasted text', text: 'đưa trước 4tr3' },
], (id, format) => `/evidence/${id}/${format}`);

test('multiple citations resolve to the original URL, uploaded photo and exact transcript', () => {
	const reply = '[ce4d84390527eee5] và [1a769f9afae5815d]. [de9debe0aedaabdb]';
	assert.deepEqual(citationParts(reply, sources), [
		{ label: 'www.chotot.com', href: link }, ' và ', { label: 'Ảnh 2', href: '/evidence/photo/image' },
		'. ', { label: 'Văn bản 3', href: '/evidence/chat/text' },
	]);
	assert.equal(copyWithCitations(reply, sources, 'https://app.test/case/1'),
		`www.chotot.com (${link}) và Ảnh 2 (https://app.test/evidence/photo/image). Văn bản 3 (https://app.test/evidence/chat/text)`);
});

test('unrecognized citations have no destination and ordinary numbers remain intact', () => {
	assert.deepEqual(citationParts('[face000000000000] [1234567890123456]', sources),
		['Nguồn không có trong vụ việc', ' ', '[1234567890123456]']);
});

test('a Markdown-wrapped ID uses the case source even if the generated destination differs', () => {
	const reply = '[ce4d84390527eee5](https://other.example)';
	const [token] = inline(reply);
	assert.deepEqual(citationParts(token.v, sources), [{ label: 'www.chotot.com', href: link }]);
	assert.equal(copyWithCitations(reply, sources, 'https://app.test'), `www.chotot.com (${link})`);
});

test('scheme-less URLs open directly and non-web schemes open the saved text', () => {
	const urls = ['example.org/tin', 'javascript:alert(1)'];
	const refs = citationSources(urls.map((url, i) => ({
		id: String(i), artifact_id: String(i), kind: 'url', filename: url, text: url,
	})), id => '/saved/' + id);
	assert.equal(refs.get('0')?.href, 'https://example.org/tin');
	assert.equal(refs.get('1')?.href, '/saved/1');
});
