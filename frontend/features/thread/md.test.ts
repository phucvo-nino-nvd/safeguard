import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse } from './md.ts';

test('bold, lists and paragraphs from an assistant reply', () => {
	const b = parse('**Verdict:** verification_required\n\n**Lý do:**\n- **Đòi cọc** trước\n- giá [link](https://x.y)\n\n1. Không chuyển cọc\n2. Gặp mặt');
	assert.deepEqual(b[0], { t: 'p', lines: [[{ t: 'b', v: 'Verdict:' }, { t: 'text', v: ' verification_required' }]] });
	assert.equal(b[2].t, 'ul');
	assert.deepEqual(b[2].t === 'ul' && b[2].items[1].text, [{ t: 'text', v: 'giá ' }, { t: 'text', v: 'link (https://x.y)' }]);
	assert.equal(b[3].t === 'ol' && b[3].items.length, 2);
});

test('<br> inside a table cell is a line break, not literal text', () => {
	const [t] = parse('| a | b |\n|---|---|\n| x <br> y<br/>z | **k** |');
	assert.ok(t.t === 'table');
	assert.deepEqual(t.rows[0][0], [{ t: 'text', v: 'x ' }, { t: 'br', v: '' }, { t: 'text', v: ' y' }, { t: 'br', v: '' }, { t: 'text', v: 'z' }]);
});

test('a heading the model wrapped in bold is still a heading', () => {
	assert.deepEqual(parse('**### Sau khi có bằng chứng**'), [{ t: 'h', level: 3, text: [{ t: 'text', v: 'Sau khi có bằng chứng' }] }]);
	assert.deepEqual(parse('### **Kết luận**'), [{ t: 'h', level: 3, text: [{ t: 'b', v: 'Kết luận' }] }]);
});
