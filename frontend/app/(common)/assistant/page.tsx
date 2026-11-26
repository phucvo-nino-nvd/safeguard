import { ReportView } from '@/features/report/report-view';

// The assistant lives in a pane beside the report; this route is the report with the pane open.
export default function AssistantPage() {
	return <ReportView paneOpen />;
}
