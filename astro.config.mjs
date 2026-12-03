// @ts-check
import { defineConfig } from 'astro/config';
import react from '@astrojs/react';
import node from '@astrojs/node';
import vercel from '@astrojs/vercel';

const adapter = process.env.DEPLOY_PLATFORM === 'vercel'
  ? vercel()
  : node({ mode: 'standalone' });

// https://astro.build/config
export default defineConfig({
  output: 'server',
  integrations: [react()],
  adapter
});