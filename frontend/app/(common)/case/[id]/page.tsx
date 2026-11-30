import { Thread } from '@/features/thread/thread';

export const dynamic = 'force-static';

export default function CasePage({ params }: { params: { id: string } }) {
	return <Thread key={params.id} caseId={params.id} />;
}
