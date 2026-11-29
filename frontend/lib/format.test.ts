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

test('checkChip and checkText format bank_account_reputation checks in hit and no_match states', () => {
	const hitCheck = {
		target: '1903123456',
		kind: 'bank_account' as const,
		check: 'bank_account_reputation' as const,
		status: 'hit' as const,
		detail: 'trùng danh sách cảnh báo',
	};
	assert.deepEqual(checkChip(hitCheck), { name: 'Tra cứu STK', state: 'trùng danh sách cảnh báo' });
	assert.equal(checkText(hitCheck), 'Cảnh báo STK: trùng danh sách cảnh báo');

	const hitNoDetail = {
		target: '1903123456',
		kind: 'bank_account' as const,
		check: 'bank_account_reputation' as const,
		status: 'hit' as const,
	};
	assert.deepEqual(checkChip(hitNoDetail), { name: 'Tra cứu STK', state: 'có cảnh báo' });
	assert.equal(checkText(hitNoDetail), 'Cảnh báo STK: có dấu hiệu rủi ro');

	const noMatchCheck = {
		target: '1903123456',
		kind: 'bank_account' as const,
		check: 'bank_account_reputation' as const,
		status: 'no_match' as const,
		detail: 'chưa ghi nhận báo cáo',
	};
	assert.deepEqual(checkChip(noMatchCheck), { name: 'Tra cứu STK', state: 'không có' });
	assert.equal(checkText(noMatchCheck), 'STK chưa ghi nhận báo cáo');

	const noMatchNoDetail = {
		target: '1903123456',
		kind: 'bank_account' as const,
		check: 'bank_account_reputation' as const,
		status: 'no_match' as const,
	};
	assert.deepEqual(checkChip(noMatchNoDetail), { name: 'Tra cứu STK', state: 'không có' });
	assert.equal(checkText(noMatchNoDetail), 'STK chưa có cảnh báo lừa đảo');
});

test('checkChip and checkText format channel_trust checks in hit and ok states', () => {
	const hitCheck = {
		target: 'fb.com/shop-abc',
		kind: 'channel' as const,
		check: 'channel_trust' as const,
		status: 'hit' as const,
		detail: 'tài khoản mới tạo 3 ngày',
	};
	assert.deepEqual(checkChip(hitCheck), { name: 'Độ tin cậy kênh bán', state: 'tài khoản mới tạo 3 ngày' });
	assert.equal(checkText(hitCheck), 'Kênh bán đáng lưu ý: tài khoản mới tạo 3 ngày');

	const hitNoDetail = {
		target: 'fb.com/shop-abc',
		kind: 'channel' as const,
		check: 'channel_trust' as const,
		status: 'hit' as const,
	};
	assert.deepEqual(checkChip(hitNoDetail), { name: 'Độ tin cậy kênh bán', state: 'độ tin cậy thấp' });
	assert.equal(checkText(hitNoDetail), 'Kênh bán đáng lưu ý: độ tin cậy thấp');

	const okCheck = {
		target: 'fb.com/shop-abc',
		kind: 'channel' as const,
		check: 'channel_trust' as const,
		status: 'ok' as const,
		detail: 'hoạt động từ 2021',
	};
	assert.deepEqual(checkChip(okCheck), { name: 'Độ tin cậy kênh bán', state: 'hoạt động từ 2021' });
	assert.equal(checkText(okCheck), 'Kênh bán: hoạt động từ 2021');

	const okNoDetail = {
		target: 'fb.com/shop-abc',
		kind: 'channel' as const,
		check: 'channel_trust' as const,
		status: 'ok' as const,
	};
	assert.deepEqual(checkChip(okNoDetail), { name: 'Độ tin cậy kênh bán', state: 'đã kiểm tra' });
	assert.equal(checkText(okNoDetail), 'Kênh bán: đã đọc thông tin kênh bán');
});

test('checkText formats blacklist not_checked differently for phone vs email', () => {
	const phoneCheck = { target: '0901234567', kind: 'phone' as const, check: 'blacklist' as const, status: 'not_checked' as const };
	assert.equal(checkText(phoneCheck), 'chưa tra danh sách lừa đảo');

	const emailCheck = { target: 'a@b.com', kind: 'email' as const, check: 'blacklist' as const, status: 'not_checked' as const };
	assert.equal(checkText(emailCheck), 'chưa có danh sách email lừa đảo để tra');
});
