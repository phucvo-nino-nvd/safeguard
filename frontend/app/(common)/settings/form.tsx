'use client';

import { useEffect, useState } from 'react';
import { useToast } from '@/components/toast';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { errorText } from '@/lib/format';
import { getOllamaModels, getSettings, saveSettings, type AssistantSettings, type OllamaModelsInfo } from '@/shared/api/client';
import s from './settings.module.css';

const KEYS = {
	model: ['enable_assistant', 'backend', 'model', 'vision_model', 'base_url'],
	privacy: ['allow_network', 'allow_web_search', 'allow_web_fetch', 'allow_vision', 'allow_cloud_ocr', 'memory_enabled'],
};

const PRESETS: { id: 'cloud' | 'local'; title: string; desc: string; patch: AssistantSettings }[] = [
	{
		id: 'cloud',
		title: 'Chế độ Cloud Online (Khuyên dùng)',
		desc: 'Dùng OpenRouter + Datalab Cloud OCR + AI Vision & tra cứu giá trực tuyến.',
		patch: { enable_assistant: true, backend: 'openrouter', model: 'openai/gpt-oss-120b', allow_network: true, allow_web_search: true, allow_web_fetch: true, allow_cloud_ocr: true, allow_vision: true },
	},
	{
		id: 'local',
		title: 'Chế độ Local 100% (Riêng tư tuyệt đối)',
		desc: 'Không gửi dữ liệu ra ngoài: dùng Ollama local + RapidOCR/Tesseract (cài qua backend/requirements-local.txt).',
		patch: { enable_assistant: true, backend: 'ollama', model: 'qwen3.5:4b', vision_model: 'qwen3.5:4b', base_url: 'http://localhost:11434', allow_network: false, allow_web_search: false, allow_web_fetch: false, allow_cloud_ocr: false, allow_vision: true },
	},
];

export function SettingsForm({ privacy = false }: { privacy?: boolean }) {
	const toast = useToast();
	const { status, reloadStatus } = useShell();
	const [values, setValues] = useState<AssistantSettings | null>(null);
	const [error, setError] = useState('');
	const [retryKey, setRetryKey] = useState(0);
	const [busy, setBusy] = useState(false);
	const [ollamaInfo, setOllamaInfo] = useState<OllamaModelsInfo | null>(null);
	const [presetWarn, setPresetWarn] = useState('');

	const locked = !!status?.settings_locked;
	const hasKey = status?.datalab_key !== false;

	useEffect(() => {
		let active = true;
		setError('');
		getSettings().then(
			(v) => {
				if (!active) return;
				setError('');
				setValues(v);
			},
			(e) => {
				if (!active) return;
				setError(errorText(e));
			},
		);
		if (!privacy) {
			getOllamaModels().then(
				(info) => {
					if (active) setOllamaInfo(info);
				},
				() => {},
			);
		}
		return () => {
			active = false;
		};
	}, [privacy, retryKey]);

	if (error || !values)
		return (
			<>
				<Header />
				<Stage>
					<div className={s.page}>
						{error ? (
							<div className={s.err}>
								<p>Không tải được dữ liệu: {error}</p>
								<button className="btn" type="button" onClick={() => setRetryKey((k) => k + 1)}>
									Thử lại
								</button>
							</div>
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
	const netOff = !values.allow_network;

	const toggle = (key: string, title: string, desc: string, sub = false) =>
		key in values && (
			<label className={`${s.toggle} ${sub ? s.sub : ''}`}>
				<b>{title}</b>
				<small>{desc}</small>
				<span className={s.switch}>
					<input type="checkbox" aria-label={title} checked={!!values[key] && !(sub && netOff)} disabled={locked || (sub && netOff)} onChange={(e) => set(key, e.target.checked)} />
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
	const text = (key: string, type = 'text', list?: string) => (value: string) => (
		<input type={type} list={list} value={value} disabled={locked} onChange={(e) => set(key, e.target.value)} />
	);

	const save = async () => {
		if (locked) return;
		setBusy(true);
		setPresetWarn('');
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

	const applyPreset = async (preset: (typeof PRESETS)[number]) => {
		if (locked) return;
		setBusy(true);
		setPresetWarn('');
		try {
			let effectivePatch = preset.patch;
			let successNotice = `Đã chuyển sang ${preset.title}`;
			let missingOllamaMsg = '';

			if (preset.patch.backend === 'ollama') {
				const info = await getOllamaModels().catch(() => ollamaInfo);
				if (info) setOllamaInfo(info);
				if (info?.reachable && info.models.length > 0) {
					const resolvedModel = info.recommended_model ?? info.models[0];
					const resolvedVision = info.recommended_vision_model ?? resolvedModel;
					effectivePatch = { ...preset.patch, model: resolvedModel, vision_model: resolvedVision };
					successNotice = `Đã áp dụng: ${preset.title} (model ${resolvedModel}).`;
				} else {
					missingOllamaMsg = `Đã lưu Chế độ Local, nhưng chưa tìm thấy model Ollama tại ${info?.base_url ?? 'http://localhost:11434'}. Hãy bật Ollama và cài model (ví dụ: ollama pull qwen3.5:4b).`;
				}
			}

			await saveSettings(effectivePatch);
			setValues((prev) => (prev ? { ...prev, ...effectivePatch } : prev));
			reloadStatus();
			if (missingOllamaMsg) {
				setPresetWarn(missingOllamaMsg);
				toast(missingOllamaMsg, false);
			} else {
				toast(successNotice, true);
			}
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	};

	const ollamaHint = (() => {
		if (presetWarn) return { text: presetWarn, warn: true };
		if (!ollamaInfo) return null;
		if (ollamaInfo.reachable && ollamaInfo.models.length > 0) {
			return {
				text: `Ollama local sẵn sàng (${ollamaInfo.models.join(', ')}) — sẽ tự chọn ${ollamaInfo.recommended_model ?? ollamaInfo.models[0]}.`,
				warn: false,
			};
		}
		if (!ollamaInfo.reachable) {
			return {
				text: `Chưa phát hiện Ollama tại ${ollamaInfo.base_url} (nếu dùng Online Cloud thì không cần Ollama).`,
				warn: true,
			};
		}
		return {
			text: `Ollama đang chạy tại ${ollamaInfo.base_url} nhưng chưa cài model nào (hãy chạy ollama pull qwen3.5:4b).`,
			warn: true,
		};
	})();

	const isCloudActive = values.backend !== 'ollama' && !!values.allow_network;
	const isLocalActive = values.backend === 'ollama' && !values.allow_network;
	const modelList = values.backend === 'ollama' ? 'ollama-models' : undefined;

	return (
		<>
			<Header />
			<Stage>
				<div className={s.page}>
					<header>
						<h1>{privacy ? 'Quyền riêng tư' : 'Cài đặt'}</h1>
						<p className={s.lead}>
							{privacy
								? 'Chọn những gì được rời khỏi máy này. Tắt truy cập mạng để mọi thứ chỉ chạy cục bộ.'
								: 'Mặc định trợ lý dùng gpt-oss-120b qua OpenRouter và ảnh được đọc bằng Datalab — cả hai gửi nội dung vụ ra ngoài. Quyền gửi dữ liệu ra ngoài nằm ở mục Quyền riêng tư.'}
						</p>
					</header>
					{locked && (
						<div className={s.lockBanner} role="status">
							Cài đặt toàn cục đang ở chế độ chỉ đọc trên bản demo công khai để tránh ảnh hưởng phiên chấm thi của giám khảo khác.
						</div>
					)}
					{!privacy && (
						<section className={s.card}>
							<h2>Chế độ vận hành nhanh</h2>
							<div className={s.presets}>
								{PRESETS.map((preset) => {
									const active = preset.id === 'cloud' ? isCloudActive : isLocalActive;
									return (
										<button
											key={preset.id}
											type="button"
											className={`${s.presetBtn} ${active ? s.presetActive : ''}`}
											disabled={busy || locked}
											onClick={() => void applyPreset(preset)}
										>
											<b>{preset.title}</b>
											<small>{preset.desc}</small>
										</button>
									);
								})}
							</div>
							{ollamaHint && (
								<p className={ollamaHint.warn ? s.presetHintWarn : s.presetHint} role={ollamaHint.warn ? 'status' : undefined}>
									{ollamaHint.text}
								</p>
							)}
						</section>
					)}
					{!privacy && (
						<section className={s.card}>
							<h2>Trợ lý & mô hình</h2>
							{toggle('enable_assistant', 'Bật trợ lý chat', 'Ollama chạy trên máy, hoặc OpenRouter/OpenAI qua API (gửi nội dung vụ ra ngoài, cần bật truy cập mạng và OPENROUTER_API_KEY/OPENAI_API_KEY). Dùng để trích xuất dữ kiện và giải thích kết luận.')}
							{field('backend', 'Backend', (value) => (
								<select value={value} disabled={locked} onChange={(e) => set('backend', e.target.value)}>
									{['ollama', 'openrouter', 'openai', 'mock'].map((o) => (
										<option key={o} value={o}>
											{o}
										</option>
									))}
								</select>
							))}
							{field('model', 'Mô hình', text('model', 'text', modelList))}
							{field('vision_model', 'Mô hình vision', text('vision_model', 'text', modelList))}
							{field('base_url', 'Địa chỉ máy chủ', text('base_url', 'url'))}
							{values.backend === 'ollama' && (
								<datalist id="ollama-models">
									{(ollamaInfo?.models ?? []).map((m) => (
										<option key={m} value={m} />
									))}
								</datalist>
							)}
						</section>
					)}
					{privacy && (
						<section className={s.card}>
							<h2>Quyền</h2>
							{toggle('allow_network', 'Cho phép truy cập mạng', 'Cổng chung cho mọi công cụ dùng mạng: GeoIP, tìm web, đọc trang.')}
							{toggle('allow_web_search', 'Tìm kiếm web', 'DuckDuckGo hoặc SearXNG. Cần bật truy cập mạng.', true)}
							{toggle('allow_web_fetch', 'Đọc trang web', 'Trợ lý được tải nội dung trang, kể cả link khả nghi — chỉ bật trong môi trường cô lập.', true)}
							{toggle('allow_cloud_ocr', 'Đọc ảnh bằng Datalab', `Ảnh chụp được tải lên máy chủ Datalab để đọc chữ — chỉ bật nếu bạn chấp nhận gửi đoạn chat ra ngoài. Cần bật truy cập mạng.${hasKey ? '' : ' Backend chưa có DATALAB_API_KEY.'}`, true)}
							{toggle(
								'allow_vision',
								'Vision',
								values.backend === 'ollama'
									? 'Cho phép gửi ảnh sản phẩm và ảnh chụp gần nhất tới mô hình vision cục bộ (Ollama). Ảnh bằng chứng vẫn được lưu cục bộ trong phiên để đối chiếu.'
									: 'Cho phép gửi ảnh sản phẩm và ảnh chụp gần nhất tới mô hình vision đám mây (OpenRouter/OpenAI). Ảnh bằng chứng vẫn được lưu cục bộ trong phiên để đối chiếu.',
							)}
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
