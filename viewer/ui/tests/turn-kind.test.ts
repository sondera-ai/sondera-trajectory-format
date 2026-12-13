import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { turnKind } from '../src/lib/components/trajectory/event/stream-context.ts';

const prompt = (actor: string) => ({ variant: 'prompt', actor, role: 'initiative' }) as never;

describe('turn kind of a context entry', () => {
	it('reads as the user only when its actor is the user', () => {
		assert.equal(turnKind(prompt('user')), 'user');
		assert.equal(turnKind(prompt('system')), 'system');
		assert.equal(turnKind(prompt('assistant')), 'assistant');
	});
});
