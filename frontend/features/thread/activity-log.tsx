import { Icon } from '@/components/icon';
import type { Activity } from './activity';
import s from './thread.module.css';

export function ActivityLog({ activity }: { activity: Activity }) {
	const { steps, outcome, seconds } = activity;
	const title = outcome === 'done' ? 'Đã hoàn tất' : outcome === 'error' ? 'Gặp lỗi' : outcome === 'stopped' ? 'Đã dừng' : 'Đang xử lý';
	return (
		<details className={s.activity} open={!outcome} data-running={outcome ? undefined : true}>
			<summary>
				<Icon name="caret-right" />
				{title}{seconds != null && ` · ${seconds || 'dưới 1'} giây`}
			</summary>
			<ol aria-label="Các bước xử lý">
				{steps.map((step, i) => (
					<li key={i}>
						<Icon name={step.icon} />
						<span>{step.label}{step.target && ` “${step.target}”`}{step.detail && <span> · {step.detail}</span>}</span>
					</li>
				))}
			</ol>
		</details>
	);
}
