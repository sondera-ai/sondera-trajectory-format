import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
	anyIfcLabel,
	producerClassText,
	showNoAdjudication,
	stripRowShown,
	type StripRowKey
} from '../src/lib/viewer/preview-facts.ts';

const none = { decisions: false, ifc: false, scan: false };
const all = { decisions: true, ifc: true, scan: true };
const ROWS: StripRowKey[] = ['checks', 'files', 'writes', 'human', 'sensitivity', 'scan'];

describe('STF Viewer run strip rows', () => {
	it('hides the sensitivity row when no loaded event carries an IFC label', () => {
		assert.equal(stripRowShown('sensitivity', none), false);
		assert.equal(stripRowShown('sensitivity', { ...none, ifc: true }), true);
	});

	it('hides the scan row when the run has no scan', () => {
		assert.equal(stripRowShown('scan', none), false);
		assert.equal(stripRowShown('scan', { ...none, scan: true }), true);
	});

	it('hides the checks row when the stream carries no decisions', () => {
		assert.equal(stripRowShown('checks', none), false);
		assert.equal(stripRowShown('checks', { ...none, decisions: true }), true);
	});

	it('keeps the recorded rows whatever the facts', () => {
		for (const row of ['files', 'writes', 'human'] as const) {
			assert.equal(stripRowShown(row, none), true);
			assert.equal(stripRowShown(row, all), true);
		}
	});

	it('shows every row when every fact is present', () => {
		assert.deepEqual(
			ROWS.filter((r) => stripRowShown(r, all)),
			ROWS
		);
	});

	it('finds an IFC label from either the run or the content label', () => {
		assert.equal(anyIfcLabel([]), false);
		assert.equal(anyIfcLabel([{}, {}]), false);
		assert.equal(anyIfcLabel([{}, { ifcLabel: 'Public' }]), true);
		assert.equal(anyIfcLabel([{ ifcContextLabel: 'Confidential' }]), true);
	});
});

describe('STF Viewer engine lanes', () => {
	it('says nothing about adjudication when the store adjudicated no root', () => {
		assert.equal(showNoAdjudication(0, { adjudicatedRoots: 0 }), false);
		assert.equal(showNoAdjudication(0, null), false);
	});

	it('says this trajectory has none when the store adjudicated others', () => {
		assert.equal(showNoAdjudication(0, { adjudicatedRoots: 3 }), true);
	});

	it('never says so when the trajectory has an engine lane', () => {
		assert.equal(showNoAdjudication(2, { adjudicatedRoots: 3 }), false);
	});
});

describe('STF Viewer producer classes', () => {
	it('shows our own producer class under a display name, not the stored value', () => {
		const shown = producerClassText('ours');
		assert.notEqual(shown, 'ours');
		assert.ok(shown.length > 0);
	});

	it('shows every other class as stored', () => {
		for (const c of [
			'environment_check',
			'human',
			'llm_judge',
			'generator_plan',
			'task_success_test',
			'x'
		])
			assert.equal(producerClassText(c), c);
	});
});
