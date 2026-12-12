import type { Check, Severity } from '@/shared/api/client';

export const SEV: Record<Severity, string> = {
	critical: 'Nghiêm trọng',
	high: 'Cao',
	medium: 'Trung bình',
	low: 'Thấp',
	info: 'Thông tin',
};

export const CHECK_NAME: Record<Check['check'], string> = {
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

export const URLISH = /^(https?:\/\/)?[\w-]+(\.[\w-]+)+(\/\S*)?$/i;
export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const cx = (...names: (string | false | null | undefined)[]) => names.filter(Boolean).join(' ');
