import assert from 'node:assert/strict';
import test from 'node:test';
import type { Assessment } from '../../shared/api/client.ts';
import { recordActivity, type Activity } from './activity.ts';

test('pairs parallel calls by id, preserves order and records incomplete calls', () => {
	const snapshots: Activity[] = [];
	const log = recordActivity('case', a => snapshots.push(a));
	for (const [id, query] of [['a', 'first'], ['b', 'second']])
		log.event({type:'tool_call', name:'web_search', call_id:id, arguments:{query}});
	log.event({type:'tool_result', name:'web_search', call_id:'b', result:{results:[{}, {}]}});
	log.finish('stopped');
	log.finish('done');
	const final = snapshots.at(-1)!;
	assert.equal(final.outcome, 'stopped');
	assert.deepEqual(final.steps.map(s => [s.target, s.detail]), [['first','Chưa nhận được kết quả'],['second','2 kết quả']]);
	assert.equal(snapshots[1].steps[1].detail, undefined);
});

test('only reports observed steps and checks once when assessment is reused', () => {
	const snapshots: Activity[] = [];
	const log = recordActivity('case', a => snapshots.push(a));
	log.event({type:'status', stage:'investigation_step', name:'verify', detail:'private internal data'});
	log.event({type:'status', stage:'unknown'});
	const assessment = {checks:[
		{check:'urlhaus',status:'not_checked'}, {check:'virustotal',status:'hit'}, {check:'virustotal',status:'tool_error'},
	]} as Assessment;
	log.assessment(assessment);
	log.event({type:'case', assessment});
	log.event({type:'token', text:'not a step'});
	log.finish('done');
	assert.deepEqual(snapshots.at(-1)!.steps, [
		{label:'Đã kiểm tra các trích dẫn cho kết luận'},
		{label:'Đọc kết quả đánh giá của vụ việc'},
		{label:'Đọc kết quả VirusTotal', detail:'2 mục · 1 mục được đánh dấu · 1 lỗi tra cứu'},
	]);
});
