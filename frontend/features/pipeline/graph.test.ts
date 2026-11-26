import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGraph, type Input } from './graph.ts';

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
	not_checked: ['bank_account_reputation'],
};
const byId = (nodes: ReturnType<typeof buildGraph>) => Object.fromEntries(nodes.map((n) => [n.id, n]));

test('finished run: every state is distinct and the score comes from the assessment', () => {
	const n = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a }));
	assert.equal(n['i0-read'].st, 'ok');
	assert.equal(n['i0-read'].note, '27 khối chữ');
	assert.equal(n['i1-read'].st, 'hit');
	assert.equal(n['i3-read'].st, 'err');
	assert.equal(n['i2-read'], undefined);
	assert.deepEqual(n.extract.from, ['i0-read', 'i1-read', 'i2', 'i3-read']);
	assert.equal(n.detect.st, 'hit');
	assert.equal(n.rules.st, 'hit');
	assert.equal(n['nc-bank_account_reputation'].st, 'off');
	assert.equal(n.score.score, 80);
	assert.equal(n.score.sev, 'critical');
	assert.deepEqual(n.score.from, ['detect', 'rules', 'nc-bank_account_reputation']);
});

test('no findings reads as "not found", never as safe; no facts means rules were not checked', () => {
	const quiet = { ...a, verdict: 'low_risk' as const, score: 5, facts_version: null, reasons: [] };
	const n = byId(buildGraph({ inputs: inputs.slice(1, 2), extract: { phase: 'done', st: 'off' }, scoring: 'done', a: quiet }));
	assert.equal(n['i1-read'].st, 'nomatch');
	assert.equal(n.detect.st, 'nomatch');
	assert.match(n.detect.note ?? '', /không có nghĩa là an toàn/);
	assert.equal(n.rules.st, 'off');
});

test('while scoring, results stay hidden; a failed assess marks the checks as tool errors', () => {
	const running = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'run', a }));
	assert.equal(running.detect.st, undefined);
	assert.equal(running.score.score, undefined);
	assert.equal(running['i1-read'].st, 'ok');
	const failed = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', failed: '500 · boom' }));
	assert.equal(failed.detect.st, 'err');
	assert.equal(failed.score.st, 'err');
});
