import assert from 'node:assert/strict';
import test from 'node:test';
import { chatLines, marksByEvidence, segments, worstMark, type Mark } from './highlight.ts';

const reasons = [
	{ severity: 'medium' as const, where: [{ evidence_id: 'e1', quote: 'chuyen coc' }] },
	{ severity: 'critical' as const, where: [{ evidence_id: 'e1', quote: 'cọc ngay' }, { evidence_id: 'e2', quote: null }] },
];

test('marks quotes ignoring accents and case, the worse severity wins on overlap', () => {
	const marks = marksByEvidence(reasons);
	assert.deepEqual(marks.e2, [{ quote: '', rank: 4, sev: 'critical' }]);
	const segs = segments('Em CHUYỂN CỌC NGAY nhé', marks.e1);
	assert.equal(segs.map((s) => s.text).join(''), 'Em CHUYỂN CỌC NGAY nhé');
	assert.deepEqual(segs.filter((s) => s.mark).map((s) => [s.text, s.mark!.sev]), [['CHUYỂN ', 'medium'], ['CỌC NGAY', 'critical']]);
});

test('unmatched text stays one plain segment; regex characters in quotes are literal', () => {
	assert.deepEqual(segments('giá 12.5tr', [{ quote: '(.*)', rank: 1, sev: 'low' }]), [{ text: 'giá 12.5tr', mark: null }]);
});

test('splits a transcript into sides and drops empty lines', () => {
	assert.deepEqual(chatLines('[left] cọc trước nha\n\n[right] ok\nghi chú'), [
		{ side: 'left', content: 'cọc trước nha' },
		{ side: 'right', content: 'ok' },
		{ side: 'plain', content: 'ghi chú' },
	]);
	assert.deepEqual(chatLines(null), []);
});

test('worstMark picks the highest severity in a box', () => {
	const marks: Mark[] = [
		{ quote: 'cọc trc', rank: 3, sev: 'high' },
		{ quote: 'trc 40', rank: 1, sev: 'low' },
	];
	assert.equal(worstMark('dc thì mình coc trc 40 r xoá bài á', marks)?.sev, 'high');
	assert.equal(worstMark('okiiieee', marks), null);
});

test('maps reported URL targets only to their source, keeping the strongest quoted match', () => {
	const check = { target: 'shop.example', status: 'hit' as const, check: 'deep_probe' as const, kind: 'link' as const, evidence_ids: ['a', 'b'] };
	const marks = marksByEvidence([{ severity: 'high', where: [{ evidence_id: 'a', quote: check.target }] }], [
		check, { ...check, status: 'no_match', evidence_ids: ['c'] }, { ...check, evidence_ids: [] },
	]);
	assert.deepEqual(Object.keys(marks), ['a', 'b']);
	assert.deepEqual(marks.a, [{ quote: check.target, rank: 3, sev: 'high' }]);
	assert.equal(worstMark('https://shop.example/pay', marks.b)?.sev, 'hit');
	assert.equal(worstMark('shop.example', marks.c ?? []), null);
});
