import type { ReactNode } from 'react';
import s from './auth.module.css';

export function AuthShell({ children }: { children: ReactNode }) {
	return (
		<div className={s.screen}>
			<header className={s.top}>
				<span className={s.brand}>
					<img src="/favicon.svg" alt="" />
					SafeGuard
				</span>
				<span className={s.tag}>Kiểm tra giao dịch trước khi chuyển tiền</span>
			</header>
			<main className={s.body}>
				<section className={s.flow}>
					<div className={s.label}>Luồng kiểm tra một vụ</div>
					<a className={s.figure} href="/workflow.png" target="_blank" rel="noreferrer" title="Mở hình gốc">
						<img src="/workflow.png" width={2414} height={1102} alt="Luồng SafeGuard: bằng chứng → đọc và chuẩn hoá → bộ phát hiện theo luật → trích dữ kiện bằng LLM → chấm điểm bằng code → trợ lý giải thích → giao diện" />
					</a>
					<p className={s.note}>Điểm và kết luận do code tính. LLM chỉ trích dữ kiện và giải thích, không chấm điểm.</p>
				</section>
				<section className={s.form}>{children}</section>
			</main>
		</div>
	);
}
