'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { useToast } from '@/components/toast';
import { Composer } from '@/features/composer/composer';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { handOff } from '@/features/thread/handoff';
import { cx, errorText } from '@/lib/format';
import { createCase, seedDemoCase } from '@/shared/api/client';
import s from '@/features/thread/thread.module.css';

const titleOf = (text: string, evidence: string, files: File[]) => (text.split('\n')[0] || evidence.split('\n')[0] || files[0]?.name || 'Vụ mới').slice(0, 60);

const DEMO_PRESETS = [
	{
		id: 'thinkpad_trap',
		badge: 'Rủi ro cao · Full Stack',
		sev: 'crit',
		title: 'ThinkPad T14 giá hời + QR cọc bẫy',
		desc: 'AI Vision + Giá thị trường + VietQR lệch tiền + STK đen + Cổng dừng chuyển tiền',
	},
	{
		id: 'hotel_call',
		badge: 'Call-Shield · Đặt phòng',
		sev: 'high',
		title: 'Đặt phòng khách sạn + Ghi âm hối cọc',
		desc: 'Bóc băng cuộc gọi Audio + Luật STK cá nhân đặt phòng + Thao túng tâm lý',
	},
	{
		id: 'legit_shop',
		badge: 'Đối chứng · Không báo oan',
		sev: 'ok',
		title: 'Shop ThinkPad uy tín cọc 500k giữ máy',
		desc: 'Cọc nhỏ theo ngữ cảnh shop thật + Điệp viên hỏi ngược & Checklist ThinkPad',
	},
] as const;

export default function HomePage() {
	const router = useRouter();
	const toast = useToast();
	const { upsertCase } = useShell();
	const [busy, setBusy] = useState(false);
	const [seeding, setSeeding] = useState<string | null>(null);
	const mounted = useRef(true);

	useEffect(() => {
		mounted.current = true;
		return () => {
			mounted.current = false;
		};
	}, []);

	const start = async (text: string, evidence: string, files: File[]): Promise<boolean> => {
		setBusy(true);
		let navigated = false;
		try {
			const c = await createCase(titleOf(text, evidence, files));
			handOff({ caseId: c.id, text, evidence, files });
			upsertCase(c);
			navigated = true;
			router.push(`/case/${encodeURIComponent(c.id)}`);
			return true;
		} catch (e) {
			toast(errorText(e));
			return false;
		} finally {
			if (mounted.current && !navigated) setBusy(false);
			else if (navigated) setTimeout(() => mounted.current && setBusy(false), 4000);
		}
	};

	const runDemo = async (presetId: string) => {
		setSeeding(presetId);
		let navigated = false;
		try {
			const c = await seedDemoCase(presetId);
			handOff({ caseId: c.id, text: 'Đánh giá giúp tôi giao dịch mẫu này dựa trên toàn bộ bằng chứng.', evidence: '', files: [], seeded: true });
			upsertCase({ id: c.id, title: c.title, updated: new Date().toISOString() });
			navigated = true;
			router.push(`/case/${encodeURIComponent(c.id)}`);
		} catch (e) {
			toast(errorText(e));
		} finally {
			if (mounted.current && !navigated) setSeeding(null);
			else if (navigated) setTimeout(() => mounted.current && setSeeding(null), 4000);
		}
	};

	return (
		<>
			<Header />
			<Stage>
				<div className={s.home}>
					<h1>Hôm nay bạn định mua gì?</h1>
					<Composer busy={busy || seeding !== null} onSend={start} placeholder="Bạn muốn hỏi gì về giao dịch này?" autoFocus />
					<section className={s.demoWrap}>
						<div className={s.demoHead}>
							<h2>Thử nhanh kịch bản thực tế</h2>
							<p>Chạy pipeline &amp; AI thật 100%, không giả lập điểm</p>
						</div>
						<div className={s.demoGrid}>
							{DEMO_PRESETS.map((p) => {
								const active = seeding === p.id;
								return (
									<button
										key={p.id}
										type="button"
										className={cx(s.demoCard, active && s.demoCardBusy)}
										disabled={busy || seeding !== null}
										onClick={() => void runDemo(p.id)}
									>
										<span className={s.demoBadge} data-sev={p.sev}>
											{p.badge}
										</span>
										<strong>{active ? 'Đang nạp kịch bản…' : p.title}</strong>
										<small>{p.desc}</small>
									</button>
								);
							})}
						</div>
						{(seeding !== null || busy) && (
							<p className={s.status} role="status">
								<span className={s.typing} />
								{seeding !== null ? 'Đang nạp kịch bản và khởi tạo hồ sơ…' : 'Đang khởi tạo hồ sơ…'}
							</p>
						)}
					</section>
				</div>
			</Stage>
			<Foot />
		</>
	);
}
