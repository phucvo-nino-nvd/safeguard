import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGraph, buildTree, type Input } from './graph.ts';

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
const byId = (nodes: ReturnType<typeof buildGraph>) => Object.fromEntries(nodes.map((n) => [n.id, n]));

test('finished run: every state is distinct and the score comes from the assessment', () => {
	const n = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a }));
	assert.equal(n['in-image'].title, '2 ảnh chụp');
	assert.equal(n['in-image'].count, 2);
	assert.equal(n['in-image-read'].st, 'err');
	assert.equal(n['in-image-read'].note, '27 khối chữ · 1/2 ảnh · 1 lỗi');
	assert.equal(n['in-url-read'].st, 'hit');
	assert.equal(n['in-text-read'], undefined);
	assert.deepEqual(n.extract.from, ['in-image-read', 'in-url-read', 'in-text']);
	assert.equal(n.detect.st, 'hit');
	assert.equal(n.rules.st, 'hit');
	assert.equal(n['ck-bank_account_reputation'], undefined);
	assert.equal(n['ck-reverse_image'].st, 'hit');
	assert.equal(n['ck-reverse_image'].note, '3 trang');
	assert.equal(n.score.score, 80);
	assert.equal(n.score.sev, 'critical');
	assert.equal(n['ck-blacklist'].st, 'nomatch');
	assert.deepEqual(n.score.from, ['detect', 'rules', 'ck-blacklist', 'ck-reverse_image']);
});

test('no findings reads as "not found", never as safe; no facts means rules were not checked', () => {
	const quiet = { ...a, verdict: 'low_risk' as const, score: 5, facts_version: null, reasons: [] };
	const n = byId(buildGraph({ inputs: inputs.slice(1, 2), extract: { phase: 'done', st: 'off' }, scoring: 'done', a: quiet }));
	assert.equal(n['in-url-read'].st, 'nomatch');
	assert.equal(n.detect.st, 'nomatch');
	assert.match(n.detect.note ?? '', /không có nghĩa là an toàn/);
	assert.equal(n.rules.st, 'off');
});

test('eleven photos are one input box and one OCR box, still reading until all are done', () => {
	const many: Input[] = Array.from({ length: 11 }, (_, i) => ({ key: `p${i}`, kind: 'image', name: `p${i}.png`, phase: i < 4 ? 'done' : 'wait', blocks: 3 }));
	const nodes = buildGraph({ inputs: many, extract: { phase: 'wait' }, scoring: 'wait' });
	assert.equal(nodes.filter((x) => x.col === 0).length, 1);
	assert.equal(nodes.filter((x) => x.col === 1).length, 1);
	const n = byId(nodes);
	assert.equal(n['in-image-read'].phase, 'run');
	const doneAll = byId(buildGraph({ inputs: many.map((x) => ({ ...x, phase: 'done' })), extract: { phase: 'wait' }, scoring: 'wait' }));
	assert.equal(doneAll['in-image-read'].note, '33 khối chữ · 11/11 ảnh');
});

test('while scoring, results stay hidden; a failed assess marks the checks as tool errors', () => {
	const running = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'run', a }));
	assert.equal(running.detect.st, undefined);
	assert.equal(running.score.score, undefined);
	assert.equal(running['in-url-read'].st, 'ok');
	const failed = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', failed: '500 · boom' }));
	assert.equal(failed.detect.st, 'err');
	assert.equal(failed.score.st, 'err');
});

test('a link input is titled by its site, not the whole URL', () => {
	const n = byId(buildGraph({ inputs: [{ key: 'u', kind: 'url', name: 'https://www.agoda.com/vi-vn/x/hotel.html?countryId=38&adults=2', phase: 'done' }], extract: { phase: 'wait' }, scoring: 'wait' }));
	assert.equal(n['in-url'].title, 'agoda.com');
});

test('an audio input renders in-audio and in-audio-read connected to extract', () => {
	const audioInputs: Input[] = [{ key: 'aud0', kind: 'audio', name: 'ghi-am-cuoc-goi.webm', phase: 'done', artifactId: 'a_aud' }];
	const n = byId(buildGraph({ inputs: audioInputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a }));
	assert.equal(n['in-audio'].icon, 'microphone');
	assert.equal(n['in-audio'].title, 'ghi-am-cuoc-goi.webm');
	assert.equal(n['in-audio'].sub, 'Ghi âm');
	assert.equal(n['in-audio-read'].icon, 'microphone');
	assert.equal(n['in-audio-read'].title, 'Bóc băng cuộc gọi');
	assert.equal(n['in-audio-read'].sub, 'Call-Shield STT');
	assert.deepEqual(n['in-audio-read'].from, ['in-audio']);
	assert.equal(n['in-audio-read'].st, 'nomatch');
	assert.deepEqual(n.extract.from, ['in-audio-read']);
});

test('Issue #8 checks (vietqr ok, market_price miss, product_vision, channel_trust) and TXN_SE_* social-eng node', () => {
	const v2 = {
		...a,
		reasons: [
			...a.reasons,
			{ finding_id: 'TXN_SE_URGENCY', severity: 'high' as const, title: 'Hối chuyển khoản gấp', explanation: '', advice: null, where: [] },
		],
		checks: [
			{ target: 'qr.jpg', kind: 'vietqr' as const, check: 'vietqr' as const, status: 'ok' as const, detail: 'VCB · 500k' },
			{ target: 'ThinkPad T14', kind: 'product' as const, check: 'market_price' as const, status: 'miss' as const, detail: 'chưa có giá tham chiếu' },
			{ target: 'laptop.jpg', kind: 'image' as const, check: 'product_vision' as const, status: 'hit' as const, detail: 'ảnh ghép / không khớp' },
			{ target: 'ShopABC', kind: 'channel' as const, check: 'channel_trust' as const, status: 'ok' as const, detail: 'kênh có lịch sử lâu năm' },
		],
	};
	const n = byId(buildGraph({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a: v2 }));
	assert.equal(n['ck-vietqr'].st, 'ok');
	assert.equal(n['ck-vietqr'].note, 'VCB · 500k');
	assert.equal(n['ck-vietqr'].icon, 'scan');
	assert.equal(n['ck-market_price'].st, 'off');
	assert.equal(n['ck-market_price'].note, 'chưa có giá tham chiếu');
	assert.equal(n['ck-product_vision'].st, 'hit');
	assert.equal(n['ck-product_vision'].title, 'Soi ảnh AI Vision');
	assert.equal(n['ck-channel_trust'].st, 'ok');
	assert.equal(n['ck-channel_trust'].icon, 'shield-check');
	assert.equal(n['social-eng'].st, 'hit');
	assert.equal(n['social-eng'].title, 'Thao túng tâm lý');
	assert.equal(n['social-eng'].icon, 'shield-warning');
	assert.deepEqual(n['social-eng'].from, ['extract']);
	assert.ok(n.score.from.includes('social-eng'));
	assert.ok(n.score.from.includes('ck-vietqr'));
	assert.ok(n.score.from.includes('ck-market_price'));
	assert.ok(n.score.from.includes('ck-product_vision'));
	assert.ok(n.score.from.includes('ck-channel_trust'));
});

test('tree branches are the backend stages; leaves are the services each stage called', () => {
	const ev = [
		{ evidence_id: 'a1', file: 'chat.jpg', score: null, facts: ['Giá 9tr', 'Cọc 2tr'], tools: [{ name: 'scam_patterns', status: 'ok' as const, found: ['Đòi cọc trước'] }, { name: 'header_forensics', status: 'degraded' as const, found: [] }] },
		{ evidence_id: 'a3', file: 'pasted text', score: null, facts: [], tools: [{ name: 'scam_patterns', status: 'ok' as const, found: [] }, { name: 'web_live', status: 'error' as const, found: [] }] },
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
	const ev = { evidence_id: 'same', file: 'image.png', score: null, facts: [] };
	const tree = buildTree({ inputs, extract: { phase: 'done', st: 'ok' }, scoring: 'done', a: { ...a, evidence: [ev, ev, ev] } });
	for (const b of tree) assert.equal(new Set(b.leaves.map((l) => l.id)).size, b.leaves.length, b.id);
});
