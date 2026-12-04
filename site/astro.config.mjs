import {defineConfig} from 'astro/config';
// Everything is inlined into one index.astro-built page, so the site can be dropped on any static host.
export default defineConfig({build: {inlineStylesheets: 'always'}});
