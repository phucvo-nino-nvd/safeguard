'use client';

import { useEffect, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { useToast } from '@/components/toast';
import { cx } from '@/lib/format';
import s from './call-shield.module.css';

const VERIFY_QUESTIONS = [
	'Cho xin địa chỉ cửa hàng / khách sạn chính xác để mình tự tra trên Google Maps.',
	'Mình chỉ cọc hoặc trả tiền sau khi bạn gọi video trực tiếp quay rõ món hàng/phòng kèm tên mình.',
	'Cho xin họ tên đầy đủ và mã đơn/mã đặt phòng, mình gọi tổng đài chính thức xác nhận xong mới chuyển.',
];

const HANGUP_SCRIPTS = [
	'Mình đang chạy xe ngoài đường không tiện mở app ngân hàng, 15 phút nữa mình gọi lại sau nhé.',
	'Mình đang họp gấp với sếp nên phải tắt máy trước, chút nữa kiểm tra xong mình nhắn tin lại.',
	'App ngân hàng máy mình đang bảo trì chưa chuyển được ngay, nếu còn hàng lát mình chủ động liên hệ nhé.',
];

type Props = {
	open: boolean;
	onClose: () => void;
	onRecordCta: () => void;
};

export function CallShieldDrawer({ open, onClose, onRecordCta }: Props) {
	const toast = useToast();
	const [copied, setCopied] = useState<number | null>(null);
	const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	useEffect(() => {
		if (!open) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === 'Escape') onClose();
		};
		document.addEventListener('keydown', onKey);
		return () => document.removeEventListener('keydown', onKey);
	}, [open, onClose]);

	useEffect(() => {
		return () => {
			if (timerRef.current) clearTimeout(timerRef.current);
		};
	}, []);

	if (!open) return null;

	const copyScript = async (idx: number, text: string) => {
		try {
			await navigator.clipboard.writeText(text);
			setCopied(idx);
			if (timerRef.current) clearTimeout(timerRef.current);
			timerRef.current = setTimeout(() => setCopied(null), 1800);
			toast('Đã chép câu thoái thác.', true);
		} catch {
			toast('Không sao chép được.');
		}
	};

	return (
		<div
			className={s.backdrop}
			role="dialog"
			aria-modal="true"
			aria-labelledby="call-shield-title"
			onClick={(e) => {
				if (e.target === e.currentTarget) onClose();
			}}
		>
			<div className={s.drawer}>
				<div className={s.banner}>
					<span className={s.bannerIcon}>
						<Icon name="shield-warning" />
					</span>
					<div className={s.bannerText}>
						<b id="call-shield-title">Lá chắn cuộc gọi khẩn cấp · Không cần mạng</b>
						<p>Hít thở sâu 3 giây — tuyệt đối KHÔNG mở app ngân hàng hay chuyển cọc khi đang nghe máy!</p>
					</div>
					<button className={s.closeBtn} type="button" aria-label="Đóng lá chắn" onClick={onClose}>
						<Icon name="x" />
					</button>
				</div>

				<div className={s.body}>
					<section className={s.section}>
						<h3>3 câu hỏi kiểm chứng đọc ngay khi nghe máy</h3>
						<ol className={s.questions}>
							{VERIFY_QUESTIONS.map((q, i) => (
								<li key={i} className={s.questionItem}>
									<span className={s.num}>{i + 1}</span>
									<span>“{q}”</span>
								</li>
							))}
						</ol>
					</section>

					<section className={s.section}>
						<h3>3 câu thoái thác cúp máy lịch sự trong 10 giây</h3>
						<div className={s.scripts}>
							{HANGUP_SCRIPTS.map((script, i) => {
								const isCopied = copied === i;
								return (
									<div key={i} className={s.scriptCard}>
										<p>“{script}”</p>
										<button
											className={cx(s.copyBtn, isCopied && s.copied)}
											type="button"
											onClick={() => void copyScript(i, script)}
										>
											<Icon name={isCopied ? 'check' : 'copy'} />
											<span>{isCopied ? 'Đã chép' : 'Chép'}</span>
										</button>
									</div>
								);
							})}
						</div>
					</section>
				</div>

				<div className={s.footer}>
					<button className={s.ctaBtn} type="button" onClick={onRecordCta}>
						<Icon name="microphone" />
						<span>Cúp máy xong → Ghi âm / tải cuộc gọi lên phân tích</span>
					</button>
				</div>
			</div>
		</div>
	);
}
