import assert from 'node:assert/strict';
import test from 'node:test';
import { checkChip, checkText, formatVnd } from './format.ts';

test('formatVnd formats positive VND amounts and returns empty string for nullish values', () => {
	assert.equal(formatVnd(5000000), `${(5000000).toLocaleString('vi-VN')} đ`);
	assert.equal(formatVnd(null), '');
	assert.equal(formatVnd(undefined), '');
});

test('checkChip and checkText format vietqr checks in ok and hit states', () => {
	const okCheck = { target: 'qr.png', kind: 'vietqr' as const, check: 'vietqr' as const, status: 'ok' as const, detail: 'Techcombank · 1903...' };
	assert.deepEqual(checkChip(okCheck), { name: 'Giải mã VietQR', state: 'Techcombank · 1903...' });
	assert.equal(checkText(okCheck), 'VietQR đã giải mã: Techcombank · 1903...');

	const okNoDetail = { target: 'qr.png', kind: 'vietqr' as const, check: 'vietqr' as const, status: 'ok' as const };
	assert.deepEqual(checkChip(okNoDetail), { name: 'Giải mã VietQR', state: 'đã đọc' });
	assert.equal(checkText(okNoDetail), 'VietQR đã giải mã');

	const hitCheck = { target: 'qr.png', kind: 'vietqr' as const, check: 'vietqr' as const, status: 'hit' as const, detail: 'QR 15.000.000đ khác chat 5.000.000đ' };
	assert.deepEqual(checkChip(hitCheck), { name: 'Giải mã VietQR', state: 'QR 15.000.000đ khác chat 5.000.000đ' });
	assert.equal(checkText(hitCheck), 'VietQR phát hiện sai lệch thông tin: QR 15.000.000đ khác chat 5.000.000đ');

	const hitNoDetail = { target: 'qr.png', kind: 'vietqr' as const, check: 'vietqr' as const, status: 'hit' as const };
	assert.deepEqual(checkChip(hitNoDetail), { name: 'Giải mã VietQR', state: 'lệch thông tin' });
	assert.equal(checkText(hitNoDetail), 'VietQR phát hiện sai lệch thông tin');
});
