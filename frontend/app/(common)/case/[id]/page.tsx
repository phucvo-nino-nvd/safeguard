import { Thread } from '@/features/thread/thread';

export const dynamic = 'force-static';

export default async function CasePage({ params }: { params: Promise<{ id: string }> }) {
	const { id } = await params;
	return <Thread key={id} caseId={id} />;
}
