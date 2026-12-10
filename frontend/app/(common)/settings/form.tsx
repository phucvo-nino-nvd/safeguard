'use client';

import { useEffect, useState } from 'react';
import { useToast } from '@/components/toast';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { errorText } from '@/lib/format';
import { getSettings, saveSettings, type AssistantSettings } from '@/shared/api/client';
import s from './settings.module.css';

const KEYS = {
	model: ['enable_assistant', 'backend', 'model', 'cloud_vision_model'],
	privacy: ['allow_web_search', 'allow_cloud_ocr', 'memory_enabled'],
};

export function SettingsForm({ privacy = false }: { privacy?: boolean }) {
	const toast = useToast();
	const { status, reloadStatus } = useShell();
	const [values, setValues] = useState<AssistantSettings | null>(null);
	const [error, setError] = useState('');
	const [busy, setBusy] = useState(false);

	const locked = !!status?.settings_locked;
	const hasKey = status?.datalab_key !== false;

	useEffect(() => {
		getSettings().then(setValues, (e) => setError(errorText(e)));
	}, []);

	if (error || !values)
		return (
			<>
				<Header />
				<Stage>
					<div className={s.page}>
						{error ? (
							<div className={s.err}>Không tải được dữ liệu: {error}</div>
						) : (
							<>
								<div className={s.skelCard} aria-hidden="true">
									<div className={`${s.skel} ${s.skelTitle}`} />
									<div className={`${s.skel} ${s.skelLine}`} />
								</div>
								<div className={s.skelCard} aria-hidden="true">
									<div className={`${s.skel} ${s.skelTitle}`} />
									<div className={`${s.skel} ${s.skelRow}`} />
									<div className={`${s.skel} ${s.skelRow}`} />
									<div className={`${s.skel} ${s.skelRow}`} />
								</div>
							</>
						)}
					</div>
				</Stage>
				<Foot />
			</>
		);
	const set = (key: string, value: string | boolean) => setValues({ ...values, [key]: value });

	const toggle = (key: string, title: string, desc: string) =>
		key in values && (
			<label className={s.toggle}>
				<b>{title}</b>
				<small>{desc}</small>
				<span className={s.switch}>
					<input type="checkbox" aria-label={title} checked={!!values[key]} disabled={locked} onChange={(e) => set(key, e.target.checked)} />
					<span />
				</span>
			</label>
		);
	const field = (key: string, title: string, input: (value: string) => React.ReactNode) =>
		key in values && (
			<label className={s.field}>
				<span>{title}</span>
				{input(String(values[key] ?? ''))}
			</label>
		);
	const text = (key: string) => (value: string) => (
		<input type="text" value={value} disabled={locked} onChange={(e) => set(key, e.target.value)} />
	);

	const save = async () => {
		if (locked) return;
		setBusy(true);
		try {
			await saveSettings(Object.fromEntries(KEYS[privacy ? 'privacy' : 'model'].filter((k) => k in values).map((k) => [k, values[k]])));
			reloadStatus();
			toast('Đã lưu.', true);
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	};

	return (
		<>
			<Header />
			<Stage>
				<div className={s.page}>
					<header>
						<h1>{privacy ? 'Quyền riêng tư' : 'Cài đặt'}</h1>
						<p className={s.lead}>
							{privacy
								? 'Chọn trợ lý được tra cứu những gì bên ngoài bằng chứng bạn gửi.'
								: 'Mặc định trợ lý dùng gpt-oss-120b qua OpenRouter và ảnh được đọc bằng Datalab — cả hai gửi nội dung vụ ra ngoài. Quyền gửi dữ liệu ra ngoài nằm ở mục Quyền riêng tư.'}
						</p>
					</header>
					{locked && (
						<div className={s.lockBanner} role="status">
							Cài đặt toàn cục đang ở chế độ chỉ đọc trên bản demo công khai.
						</div>
					)}
					{!privacy && (
						<section className={s.card}>
							<h2>Trợ lý & mô hình</h2>
							{toggle('enable_assistant', 'Bật trợ lý chat', 'OpenRouter hoặc OpenAI qua API (cần OPENROUTER_API_KEY/OPENAI_API_KEY). Dùng để trích xuất dữ kiện, điều tra và giải thích kết luận.')}
							{field('backend', 'Backend', (value) => (
								<select value={value} disabled={locked} onChange={(e) => set('backend', e.target.value)}>
									{(status?.backends ?? [value]).map((o) => (
										<option key={o} value={o}>
											{o}
										</option>
									))}
								</select>
							))}
							{field('model', 'Mô hình', text('model'))}
							{field('cloud_vision_model', 'Mô hình vision', text('cloud_vision_model'))}
						</section>
					)}
					{privacy && (
						<section className={s.card}>
							<h2>Quyền</h2>
							{toggle('allow_web_search', 'Tìm kiếm web', 'Trợ lý được tìm và đọc trang web (DuckDuckGo/SearXNG), tra cứu link, số tài khoản, giá thị trường, địa điểm và tìm ảnh trùng. Giống nút 🌐 trong ô chat.')}
							{toggle('allow_cloud_ocr', 'Đọc ảnh bằng Datalab', `Ảnh chụp được tải lên máy chủ Datalab để đọc chữ. Tắt thì ảnh không được đọc chữ, chỉ còn đọc mã QR.${hasKey ? '' : ' Backend chưa có DATALAB_API_KEY.'}`)}
							{toggle('memory_enabled', 'Ghi nhớ hội thoại', 'Lưu tin nhắn của vụ trong SQLite trên máy.')}
						</section>
					)}
					<div className={s.actions}>
						<button className="btn primary" type="button" disabled={busy || locked} onClick={save}>
							Lưu
						</button>
					</div>
				</div>
			</Stage>
			<Foot />
		</>
	);
}
