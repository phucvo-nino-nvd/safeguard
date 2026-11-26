import type { Severity, Verdict } from '@/shared/api/client';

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

export const KIND: Record<string, { label: string; row: string; cls: string }> = {
	image: { label: 'Ảnh', row: 'Ảnh chụp', cls: 's-info' },
	url: { label: 'URL', row: 'Link', cls: 's-high' },
	text: { label: 'Văn bản', row: 'Chữ dán vào', cls: 'muted' },
	email: { label: 'Email', row: 'Email', cls: 's-medium' },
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

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const scoreSev = (s: number | null) =>
	s == null ? 'none' : s >= 70 ? 'critical' : s >= 40 ? 'high' : s >= 20 ? 'medium' : 'none';

export const time = (iso: string) => {
	const d = new Date(iso);
	return isNaN(d.getTime()) ? '' : d.toLocaleString('vi-VN', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
};
