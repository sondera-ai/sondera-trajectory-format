// Markdown for untrusted transcript text. Raw HTML in the text is shown as
// written, escaped, never parsed: a sanitizer would drop an element it does
// not know together with its text, so a runtime's tag-wrapped message (such as
// `<event>…</event>`) would render as nothing. No `$lib` imports, so node
// tests load this file directly.
import { Marked } from 'marked';

const ESCAPES: Record<string, string> = {
	'&': '&amp;',
	'<': '&lt;',
	'>': '&gt;',
	'"': '&quot;',
	"'": '&#39;'
};

export function escapeHtml(text: string): string {
	return text.replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

const markdown = new Marked({
	gfm: true,
	breaks: true,
	renderer: {
		html({ text }) {
			return escapeHtml(text);
		}
	}
});

/** `text` as HTML, with any raw HTML in it escaped. Sanitize before use. */
export function markdownHtml(text: string): string {
	return markdown.parse(text ?? '') as string;
}
