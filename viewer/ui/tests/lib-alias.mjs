// Resolves the app's `$lib` alias, and the extensionless relative imports
// in its TypeScript, for node tests, as Vite resolves them in the app.
// `$env/dynamic/private` reads `process.env`, as it does under adapter-node.
import { registerHooks } from 'node:module';
import { statSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const lib = fileURLToPath(new URL('../src/lib/', import.meta.url));

const isFile = (p) => {
	try {
		return statSync(p).isFile();
	} catch {
		return false;
	}
};

/** The module file `base` names, as Vite finds it. */
function moduleFile(base) {
	return [
		base,
		`${base}.ts`,
		`${base}.js`,
		path.join(base, 'index.ts'),
		path.join(base, 'index.js')
	].find(isFile);
}

registerHooks({
	resolve(specifier, context, next) {
		if (specifier === '$env/dynamic/private')
			return { url: 'data:text/javascript,export const env = process.env;', shortCircuit: true };
		let base;
		if (specifier.startsWith('$lib/')) base = path.join(lib, specifier.slice('$lib/'.length));
		else if (
			/^\.\.?\//.test(specifier) &&
			!path.extname(specifier) &&
			context.parentURL?.startsWith('file:')
		)
			base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier);
		const found = base && moduleFile(base);
		return next(found ? pathToFileURL(found).href : specifier, context);
	}
});
