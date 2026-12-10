import assert from 'node:assert/strict';
import test from 'node:test';
import { buildTree, scoreOf, type Input } from './graph.ts';

const inputs: Input[] = [
	{ key: 'i0', kind: 'image', name: 'chat.jpg', phase: 'done', artifactId: 'a1', blocks: 27 },
	{ key: 'i1', kind: 'url', name: 'shopee.vn-thanhtoan.com', phase: 'done', artifactId: 'a2' },
	{ key: 'i2', kind: 'text', name: 'Đoạn chữ', phase: 'done', artifactId: 'a3' },
	{ key: 'i3', kind: 'image', name: 'hong.jpg', phase: 'done', error: '501 · no OCR engine' },
];
const a = {
	verdict: 'high_risk' as const,
	score: 80.4,
	summary: '',
	facts_version: 1,
	facts_stale: false,
	reasons: [
		{ finding_id: 'URL_LOOKALIKE', severity: 'critical' as const, title: 'Tên miền giả Shopee', explanation: '', advice: null, where: [{ evidence_id: 'a2', file: null, quote: null }] },
		{ finding_id: 'TXN_DEPOSIT', severity: 'high' as const, title: 'Cọc trước', explanation: '', advice: null, where: [] },
	],
	evidence: [],
	missing: [],
	not_checked: ['bank_account_reputation', 'market_price'],
	checks: [
		{ target: 'chat.jpg', kind: 'image' as const, check: 'reverse_image' as const, status: 'hit' as const, detail: '3 trang' },
		{ target: '0901234567', kind: 'phone' as const, check: 'blacklist' as const, status: 'not_checked' as const },
		{ target: 'shopee.vn-thanhtoan.com', kind: 'domain' as const, check: 'blacklist' as const, status: 'no_match' as const },
	],
};
test('score comes from the assessment only once scoring is done; a failed assess is an error', () => {
	assert.deepEqual(scoreOf({ inputs, extract: { phase: 'done' }, scoring: 'done', a }), { phase: 'done', score: 80, sev: 'critical', note: 'Rủi ro cao', err: false });
	assert.equal(scoreOf({ inputs, extract: { phase: 'done' }, scoring: 'run', a }).score, undefined);
	assert.equal(scoreOf({ inputs, extract: { phase: 'done' }, scoring: 'done', failed: '500 · boom' }).err, true);
	assert.deepEqual(scoreOf({ inputs, extract: { phase: 'done' }, scoring: 'done', a: { ...a, verdict: null, score: null } }), { phase: 'done', score: undefined, sev: undefined, note: 'Chưa có kết luận', err: false });
});

test('intake leaves: link titled by its site, image notes its text blocks, failed upload is an error', () => {
	const tree = buildTree({ inputs: [...inputs, { key: 'u', kind: 'url', name: 'https://www.agoda.com/vi-vn/x/hotel.html?adults=2', phase: 'done' }], extract: { phase: 'wait' }, scoring: 'wait' });
	const leaves = tree[0].leaves;
	assert.equal(leaves[0].note, '27 khối chữ');
	assert.equal(leaves[3].st, 'err');
	assert.equal(leaves[4].title, 'agoda.com');
});

test('tree branches are the backend stages; leaves are the services each stage called', () => {
	const ev = [
		{ evidence_id: 'a1', file: 'chat.jpg', facts: ['Giá 9tr', 'Cọc 2tr'], tools: [{ name: 'scam_patterns', status: 'ok' as const, found: ['Đòi cọc trước'] }, { name: 'header_forensics', status: 'degraded' as const, found: [] }] },
		{ evidence_id: 'a3', file: 'pasted text', facts: [], tools: [{ name: 'scam_patterns', status: 'ok' as const, found: [] }, { name: 'web_live', status: 'error' as const, found: [] }] },
	];
	const tree = buildTree({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a: { ...a, evidence: ev } });
	const b = Object.fromEntries(tree.map((x) => [x.id, x]));
	assert.deepEqual(tree.map((x) => x.id), ['intake', 'extract', 'detect', 'lookup', 'score']);
	assert.deepEqual(b.intake.leaves.map((l) => l.sub), ['Datalab OCR', 'Phân tích link', 'Chữ dán vào', 'Datalab OCR']);
	assert.deepEqual(b.extract.leaves.map((l) => [l.title, l.st]), [['chat.jpg', 'ok'], ['Chữ dán vào', 'nomatch']]);
	assert.deepEqual(b.detect.leaves.map((l) => [l.id, l.st]), [['t-scam_patterns', 'hit'], ['t-web_live', 'err']]);
	assert.equal(b.detect.leaves[0].sub, 'scam_patterns');
	assert.deepEqual(b.lookup.leaves.map((l) => l.st), ['hit', 'off', 'nomatch', 'off', 'off']);
	assert.deepEqual(b.lookup.leaves.slice(3).map((l) => l.title), ['Tra số tài khoản', 'Giá thị trường']);
	assert.deepEqual(b.score.leaves.map((l) => l.icon), ['warning', 'scales']);
	assert.equal(b.score.st, 'hit');
});

test('tree branches wait while scoring runs', () => {
	const tree = buildTree({ inputs: inputs.slice(0, 1), extract: { phase: 'run' }, scoring: 'wait' });
	assert.deepEqual(tree.map((x) => [x.id, x.phase, x.st]), [['intake', 'done', 'ok'], ['extract', 'run', undefined], ['detect', 'wait', undefined], ['lookup', 'wait', undefined], ['deep', 'wait', undefined], ['score', 'wait', undefined]]);
});

test('the same photo sent twice still gives every leaf its own id', () => {
	const ev = { evidence_id: 'same', file: 'image.png', facts: [] };
	const tree = buildTree({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a: { ...a, evidence: [ev, ev, ev] } });
	for (const b of tree) assert.equal(new Set(b.leaves.map((l) => l.id)).size, b.leaves.length, b.id);
});

test('while the backend reassesses, finished stages are done, the live one runs, later ones wait', () => {
	const phases = (assessing: string) => Object.fromEntries(buildTree({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'run', a, assessing }).map((b) => [b.id, b.phase]));
	assert.deepEqual(phases('detect'), { intake: 'done', detect: 'run', lookup: 'wait', deep: 'wait', score: 'wait' });
	assert.deepEqual(phases('rules'), { intake: 'done', lookup: 'done', score: 'run' });
	assert.deepEqual(phases('investigate'), { intake: 'done', lookup: 'done', score: 'run' });
});
