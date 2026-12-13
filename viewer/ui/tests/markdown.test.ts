import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { markdownHtml } from '../src/lib/markdown.ts';

describe('markdown of transcript text', () => {
	it('shows a tag-wrapped message as written, text included', () => {
		const html = markdownHtml('<event>poll result 42</event>');
		assert.ok(html.includes('poll result 42'));
		assert.ok(html.includes('&lt;event&gt;'));
		assert.ok(!html.includes('<event>'));
	});

	it('escapes inline HTML and still renders markdown', () => {
		const html = markdownHtml('**bold** and <b>raw</b>');
		assert.ok(html.includes('<strong>bold</strong>'));
		assert.ok(html.includes('&lt;b&gt;raw&lt;/b&gt;'));
	});
});
