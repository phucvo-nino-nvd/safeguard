import { Thread } from '@/features/thread/thread';

export default function CasePage({ params }: { params: { id: string } }) {
	return <Thread key={params.id} caseId={params.id} />;
}
