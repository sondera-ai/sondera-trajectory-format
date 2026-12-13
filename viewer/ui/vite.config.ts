import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig(({ command }) => ({
	plugins: [tailwindcss(), sveltekit()],
	// Loopback only: store content is hostile benchmark data.
	server: { host: '127.0.0.1', port: 5181, strictPort: false },
	preview: { host: '127.0.0.1' },
	ssr: {
		// Workspace packages export TypeScript sources; the build inlines
		// everything so the output runs without node_modules.
		noExternal: command === 'build' ? true : [/^@sondera\//]
	}
}));
