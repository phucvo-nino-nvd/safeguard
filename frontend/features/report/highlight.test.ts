import assert from 'node:assert/strict';
import test from 'node:test';
import { chatLines, evidenceMarks, segments, distinctSignals } from './highlight.ts';
import type { Assessment, Check } from '../../shared/api/client.ts';

type Reason = Assessment['reasons'][number];
function reason(id: string, quote: string | null, severity: Reason['severity'] = 'high'): Reason {
	return { finding_id: id, title: id, severity, explanation: 'long report', advice: 'advice', where: [{ evidence_id: 'e1', file: null, quote }] };
}

test('keeps every applicable rule on overlapping text with the strongest first', () => {
	const marks = evidenceMarks('e1', '', [reason('first', 'chuyen coc', 'medium'), reason('second', 'cọc ngay', 'critical'), reason('second', 'cọc ngay', 'critical')]);
	const text = '📷 Em CHUYỂN CỌC NGAY nhé';
	const parts = segments(text, marks);
	assert.equal(parts.map(p => p.text).join(''), text);
	assert.deepEqual(parts.filter(p => p.marks.length).map(p => [p.text, distinctSignals(p.marks).map(m => m.text)]),
		[['CHUYỂN ', ['first']], ['CỌC', ['second', 'first']], [' NGAY', ['second']]]);
});

test('matches literal punctuation, retains attachment-only signals and ignores other evidence', () => {
	const reasons = [reason('literal', '(.*)'), reason('whole', null)];
	const marks = evidenceMarks('e1', '', reasons);
	assert.deepEqual(segments('12.5tr', marks), [{text:'12.5tr', marks:[]}]);
	assert.equal(marks.find(m => !m.quote)?.text, 'whole');
	assert.deepEqual(evidenceMarks('other', '', reasons), []);
});

test('splits a transcript into sides and drops empty lines', () => {
	assert.deepEqual(chatLines('[left] cọc trước nha\n\n[right] ok\nghi chú'), [
		{ side: 'left', content: 'cọc trước nha' }, { side: 'right', content: 'ok' }, { side: 'plain', content: 'ghi chú' },
	]);
	assert.deepEqual(chatLines(null), []);
});

test('describes each reviewed rule with only the details supplied in its evidence', () => {
	const cases = [
		['TXN_DEPOSIT_BEFORE_INSPECTION', 'chuyển cọc 500.000 đồng trong 10 phút', 'Người bán yêu cầu bạn cọc 500.000 đồng trong vòng 10 phút, trước khi xem máy.'],
		['TXN_DEPOSIT_BEFORE_INSPECTION', 'máy giá 5 triệu, cọc trước', 'Người bán yêu cầu bạn cọc trước khi xem máy.'],
		['TXN_PRESSURE', 'Chốt nhanh kẻo người khác mua', 'Người bán giục bạn quyết định ngay bằng cách nhắc đến người mua khác.'],
		['TXN_AVOIDS_MEETING', 'không cho xem hàng, chuyển trước rồi mình gửi', 'Người bán yêu cầu chuyển tiền trước và từ chối cho bạn xem hàng.'],
		['TXN_ACCOUNT_NAME_MISMATCH', 'Tên B', 'Tên chủ tài khoản nhận tiền khác với tên người bán cung cấp trong cuộc trò chuyện.'],
		['TXN_OTP_REQUEST', 'Gửi mình mã OTP vừa nhận nhé', 'Người bán yêu cầu bạn gửi mã OTP vừa nhận.'],
		['TXN_PAY_TO_RECEIVE', 'Nạp thêm 200.000 đồng thì mới rút được tiền', 'Bạn được yêu cầu nạp thêm 200.000 đồng để rút tiền.'],
	];
	for (const [id, quote, text] of cases)
		assert.equal(evidenceMarks('e1', 'Mình có thể đến xem máy ảnh trước không?', [reason(id, quote)])[0].text, text);
	const meet = reason('TXN_DEPOSIT_BEFORE_INSPECTION', 'Qua xem máy được, cọc trước giúp mình', 'medium');
	assert.equal(evidenceMarks('e1', meet.where[0].quote!, [meet])[0].text, 'Người bán đồng ý cho xem máy nhưng yêu cầu đặt cọc trước buổi hẹn.');
});

test('merges a provider hit with its own rule, preserves independent hits and source scope', () => {
	const vt: Check = {target:'shop.example', check:'virustotal', detail:'3/72 engine', status:'hit', kind:'domain', evidence_ids:['e1']};
	const urlhaus: Check = {...vt, kind:'link', target:'https://shop.example/pay', check:'urlhaus', detail:'link phát tán mã độc (malware)'};
	const marks = evidenceMarks('e1', '', [reason('INTEL_VIRUSTOTAL', 'shop.example')], [vt, urlhaus, {...vt, status:'no_match', detail:'0/72'}]);
	const signals = distinctSignals(segments(urlhaus.target, marks).flatMap(s => s.marks));
	assert.deepEqual(signals.map(m => [m.sev, m.text]), [
		['high', '3 trong 72 công cụ trên VirusTotal đã đánh dấu tên miền này là đáng ngờ hoặc độc hại.'],
		['hit', 'URLhaus ghi nhận URL này trong danh sách phát tán mã độc.'],
	]);
	assert.deepEqual(evidenceMarks('e2', '', [], [vt]), []);
	assert.match(evidenceMarks('e1','',[],[{...urlhaus,detail:'host từng có 2 link mã độc'}])[0].text, /host từng có 2 link/);
});
