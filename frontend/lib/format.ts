import type { Check, Severity, Verdict } from '@/shared/api/client';

export const VERDICT: Record<Verdict, { label: string; sev: Severity }> = {
	high_risk: { label: 'Rủi ro cao', sev: 'critical' },
	suspicious: { label: 'Đáng ngờ', sev: 'high' },
	verification_required: { label: 'Cần kiểm chứng', sev: 'medium' },
	low_risk: { label: 'Rủi ro thấp', sev: 'low' },
};

export const SEV: Record<Severity, string> = {
	critical: 'Nghiêm trọng',
	high: 'Cao',
	medium: 'Trung bình',
	low: 'Thấp',
	info: 'Thông tin',
};

export const MISSING: Record<string, string> = {
	facts_not_extracted: 'Chưa trích xuất dữ kiện từ bằng chứng (bật trợ lý rồi kiểm tra lại, hoặc hỏi trợ lý).',
	product: 'Chưa rõ món hàng: model, cấu hình, tình trạng.',
	asking_price: 'Chưa rõ giá bán.',
	payment_method: 'Chưa rõ cách thanh toán: COD, gặp trực tiếp hay chuyển khoản trước.',
	seller_identity: 'Chưa rõ người bán là ai: tên, số điện thoại, trang cá nhân.',
};

export const NOT_CHECKED: Record<string, { long: string; short: string }> = {
	bank_account_reputation: { long: 'Số tài khoản chưa được tra trong danh sách lừa đảo.', short: 'số tài khoản' },
	market_price: { long: 'Giá chưa được so với giá thị trường.', short: 'giá thị trường' },
	reverse_image: { long: 'Ảnh sản phẩm chưa được tìm ngược nguồn.', short: 'ảnh sản phẩm' },
};

export const TOOL: Record<string, string> = {
	scam_patterns: 'Kịch bản lừa đảo',
	content_nlp: 'Lời thúc ép, giả danh',
	ai_authorship: 'Chữ do AI viết',
	url_analyzer: 'Phân tích link',
	platform_verify: 'Đối chiếu link với sàn',
	web_live: 'Mở trang đích',
	threat_intel: 'Danh sách cảnh báo',
	header_forensics: 'Header email',
	attachment_analyzer: 'Tệp đính kèm',
};
export const EMAIL_ONLY = new Set(['header_forensics', 'attachment_analyzer']);

const ONLINE: Record<string, string> = { safe_browsing: 'Google Safe Browsing', urlhaus: 'URLhaus', virustotal: 'VirusTotal' };
const STATUS = { hit: 'báo nguy hiểm', no_match: 'không có', not_checked: 'chưa tra', tool_error: 'lỗi' };

export const checkText = (c: Check) => {
	if (c.check === 'geocode')
		return ({
			ok: `có trên bản đồ OpenStreetMap${c.detail ? `: ${c.detail}` : ''} (không chứng minh người bán ở đó)`,
			miss: 'không tìm thấy trên OpenStreetMap (nhiều số nhà chưa có trên đó, chưa phải dấu hiệu xấu)',
			hit: '',
			not_checked: 'chưa tra bản đồ (bật 🌐 Mạng)',
			tool_error: `lỗi khi tra bản đồ${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status];
	if (c.check === 'place_reviews')
		return [
			({
				hit: `${c.detail}. Có đánh giá thấp hoặc bình luận than phiền`,
				no_match: `${c.detail}. Không thấy bình luận than phiền (không chứng minh người bán là cửa hàng này)`,
				miss: 'không thấy cửa hàng nào ở địa chỉ này trên Google Maps',
				not_checked: 'chưa tra Google Maps (thiếu GOOGLE_PLACE_API_KEY / GOOGLE_VISION_API_KEY hoặc tắt 🌐 Mạng)',
				tool_error: `lỗi khi tra Google Maps${c.detail ? ` (${c.detail})` : ''}`,
			} as Record<string, string>)[c.status],
			...(c.reviews ?? []),
		].join('\n');
	if (c.check === 'same_area')
		return c.status === 'hit' ? `các địa chỉ nằm ở tỉnh/thành khác nhau: ${c.detail}` : `các địa chỉ cùng ở ${c.detail}`;
	if (c.check === 'vietqr')
		return ({
			hit: `VietQR phát hiện sai lệch thông tin${c.detail ? `: ${c.detail}` : ''}`,
			no_match: `VietQR đã giải mã${c.detail ? `: ${c.detail}` : ''}`,
			ok: `VietQR đã giải mã${c.detail ? `: ${c.detail}` : ''}`,
			not_checked: 'chưa giải mã VietQR',
			tool_error: `lỗi giải mã VietQR${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status] ?? '';
	if (c.check === 'bank_account_reputation')
		return ({
			hit: `Cảnh báo STK: ${c.detail || 'có dấu hiệu rủi ro'}`,
			no_match: `STK ${c.detail || 'chưa có cảnh báo lừa đảo'}`,
			not_checked: 'chưa tra cứu STK',
			tool_error: `lỗi khi tra cứu STK${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status] ?? '';
	if (c.check === 'channel_trust')
		return ({
			hit: `Kênh bán đáng lưu ý: ${c.detail || 'độ tin cậy thấp'}`,
			ok: `Kênh bán: ${c.detail || 'đã đọc thông tin kênh bán'}`,
			no_match: `Kênh bán: ${c.detail || 'đã kiểm tra'}`,
			not_checked: 'chưa đánh giá kênh bán',
			tool_error: `lỗi kiểm tra kênh bán${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status] ?? '';
	if (c.check === 'market_price')
		return ({
			hit: `Giá thị trường: ${c.detail || 'rẻ bất thường so với mặt bằng chung'}`,
			ok: `Giá thị trường: ${c.detail || 'trong vùng giá tham chiếu'}`,
			no_match: `Giá thị trường: ${c.detail || 'trong vùng giá tham chiếu'}`,
			miss: c.detail || 'chưa đủ dữ liệu giá tham chiếu',
			not_checked: c.detail || 'chưa so giá thị trường (bật 🌐 Mạng)',
			tool_error: `lỗi khi tra giá thị trường${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status] ?? '';
	if (c.check === 'product_vision')
		return ({
			hit: `Cảnh báo ảnh sản phẩm: ${c.detail || 'có dấu hiệu ảnh mạng hoặc không khớp lời rao'}`,
			ok: `Nhận xét AI Vision: ${c.detail || 'đã kiểm tra ngoại trang ảnh sản phẩm'}`,
			no_match: `Nhận xét AI Vision: ${c.detail || 'đã kiểm tra ngoại trang ảnh sản phẩm'}`,
			not_checked: c.detail || 'chưa soi ảnh bằng AI Vision (thiếu OPENROUTER_API_KEY hoặc tắt 🌐 Mạng)',
			tool_error: `lỗi AI Vision${c.detail ? ` (${c.detail})` : ''}`,
		} as Record<string, string>)[c.status] ?? '';
	const st = c.status as Exclude<Check['status'], 'miss' | 'ok'>;
	if (c.check in ONLINE) return `${ONLINE[c.check]} ${STATUS[st]}${c.detail ? ` (${c.detail})` : ''}`;
	if (c.check === 'reverse_image')
		return {
			hit: `đã có trên mạng (${c.detail})`,
			no_match: 'Google không tìm thấy ảnh trùng',
			not_checked: `chưa tìm ngược ảnh${c.detail ? ` (${c.detail})` : ''}`,
			tool_error: `lỗi khi tìm ngược ảnh${c.detail ? ` (${c.detail})` : ''}`,
		}[st];
	if (c.check === 'expand')
		return {
			hit: `dẫn tới ${c.detail}`,
			no_match: `dẫn tới ${c.detail} (chỉ hỏi dịch vụ rút gọn, không mở trang)`,
			not_checked: 'chưa mở link rút gọn (bật 🌐 Mạng)',
			tool_error: `không mở được link rút gọn${c.detail ? ` (${c.detail})` : ''}`,
		}[st];
	if (c.check === 'web_search')
		return {
			hit: `tìm web: ${c.detail} (lời kể chưa xác minh)`,
			no_match: 'tìm web: không thấy trang nào nhắc tới kèm "lừa đảo"',
			not_checked: 'chưa tìm web (bật 🌐 Mạng)',
			tool_error: 'tìm web lỗi hoặc không có kết quả',
		}[st];
	if (c.check === 'blacklist')
		return {
			hit: 'có trong danh sách lừa đảo',
			no_match: 'không có trong danh sách lừa đảo đã biết',
			not_checked: c.kind === 'email' ? 'chưa có danh sách email lừa đảo để tra' : 'chưa tra danh sách lừa đảo',
			tool_error: 'lỗi khi tra danh sách lừa đảo',
		}[st];
	return {
		hit: `tên miền mới đăng ký${c.detail ? ` ngày ${c.detail}` : ''}`,
		no_match: `tên miền có từ ${c.detail}`,
		not_checked: 'chưa tra tuổi tên miền (bật 🌐 Mạng)',
		tool_error: 'không lấy được ngày đăng ký tên miền',
	}[st];
};

export const FACTS: [string, string][] = [
	['product', 'Món hàng'],
	['asking_price', 'Giá bán'],
	['seller_identity', 'Người bán'],
	['payment_method', 'Thanh toán'],
];

const CHECK_NAME: Record<Check['check'], string> = {
	blacklist: 'Danh sách lừa đảo',
	domain_age: 'Tuổi tên miền',
	safe_browsing: 'Safe Browsing',
	urlhaus: 'URLhaus',
	virustotal: 'VirusTotal',
	expand: 'Link rút gọn',
	reverse_image: 'Tìm ngược ảnh',
	web_search: 'Tìm web',
	geocode: 'Bản đồ',
	same_area: 'Cùng khu vực',
	place_reviews: 'Google Maps',
	vietqr: 'Giải mã VietQR',
	bank_account_reputation: 'Tra cứu STK',
	channel_trust: 'Độ tin cậy kênh bán',
	market_price: 'Giá thị trường',
	product_vision: 'Soi ảnh AI Vision',
	deep_probe: 'Điều tra sâu',
};

export const formatVnd = (n?: number | null) => (n != null && Number.isFinite(n) ? `${Math.round(n).toLocaleString('vi-VN')} đ` : '');

export const checkChip = (c: Check) => {
	const state =
		c.status === 'not_checked'
			? 'chưa tra'
			: c.status === 'tool_error'
				? 'lỗi'
				: c.check === 'vietqr'
					? c.status === 'hit' ? c.detail || 'lệch thông tin' : c.detail || 'đã đọc'
					: c.check === 'bank_account_reputation'
						? c.status === 'hit' ? c.detail || 'có cảnh báo' : 'không có'
						: c.check === 'channel_trust'
							? c.status === 'hit' ? c.detail || 'độ tin cậy thấp' : c.detail || 'đã kiểm tra'
						: c.check === 'market_price'
							? c.status === 'miss' ? 'chưa đủ dữ liệu' : c.detail || (c.status === 'hit' ? 'rẻ bất thường' : 'hợp lý')
						: c.check === 'deep_probe'
							? c.detail || (c.status === 'hit' ? 'có dấu hiệu rủi ro' : 'đã đọc')
						: c.check === 'product_vision'
							? c.detail || (c.status === 'hit' ? 'có dấu hiệu bất thường' : 'đã soi ảnh')
					: c.check === 'geocode'
					? c.status === 'miss' ? 'không thấy' : c.detail || 'có trên bản đồ'
					: c.check === 'place_reviews'
						? c.status === 'hit' ? 'có than phiền' : c.status === 'miss' ? 'không thấy' : c.detail?.split(': ').pop() || 'có cửa hàng'
					: c.check === 'same_area'
						? c.status === 'hit' ? 'khác tỉnh/thành' : 'cùng tỉnh/thành'
				: c.check === 'domain_age'
					? `${c.status === 'hit' ? 'mới đăng ký' : 'từ'} ${c.detail ?? ''}`.trim()
					: c.check === 'expand'
						? c.detail || 'đã mở'
						: c.status === 'hit'
							? c.check === 'web_search' ? 'có người cảnh báo' : 'có cảnh báo'
							: c.check === 'virustotal' && c.detail ? c.detail : 'không có';
	return { name: CHECK_NAME[c.check], state };
};

export const URLISH = /^(https?:\/\/)?[\w-]+(\.[\w-]+)+(\/\S*)?$/i;
export const errorText =(e: unknown) => (e instanceof Error ? e.message : String(e));

export const cx = (...names: (string | false | null | undefined)[]) => names.filter(Boolean).join(' ');
