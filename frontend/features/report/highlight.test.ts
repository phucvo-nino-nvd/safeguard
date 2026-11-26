import assert from 'node:assert/strict';
import test from 'node:test';
import { chatLines, marksByEvidence, segments, worstMark } from './highlight.ts';

const reasons = [
	{ severity: 'medium', title: 'Hối thúc', where: [{ evidence_id: 'e1', quote: 'chuyen coc' }] },
	{ severity: 'critical', title: 'Cọc trước', where: [{ evidence_id: 'e1', quote: 'cọc ngay' }, { evidence_id: 'e2', quote: null }] },
];

test('marks quotes ignoring accents and case, the worse severity wins on overlap', () => {
	const marks = marksByEvidence(reasons);
	assert.deepEqual(Object.keys(marks), ['e1']);
	const segs = segments('Em CHUYỂN CỌC NGAY nhé', marks.e1);
	assert.equal(segs.map((s) => s.text).join(''), 'Em CHUYỂN CỌC NGAY nhé');
	assert.deepEqual(segs.filter((s) => s.mark).map((s) => [s.text, s.mark!.sev]), [['CHUYỂN ', 'medium'], ['CỌC NGAY', 'critical']]);
});

test('unmatched text stays one plain segment; regex characters in quotes are literal', () => {
	assert.deepEqual(segments('giá 12.5tr', [{ quote: '(.*)', rank: 1, sev: 'low', title: '' }]), [{ text: 'giá 12.5tr', mark: null }]);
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
	const marks = [
		{ quote: 'cọc trc', rank: 3, sev: 'high', title: 'Cọc trước' },
		{ quote: 'trc 40', rank: 1, sev: 'low', title: 'x' },
	];
	assert.equal(worstMark('dc thì mình coc trc 40 r xoá bài á', marks)?.sev, 'high');
	assert.equal(worstMark('okiiieee', marks), null);
});
