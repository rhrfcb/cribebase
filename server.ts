import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { userRouter } from './src/routes/userRoutes.ts';
import { driveRouter } from './src/routes/driveRoutes.ts';
import { sharingRouter } from './src/routes/sharingRoutes.ts';
import { adminRouter } from './src/routes/adminRoutes.ts';

async function startServer() {
  const app = express();
  const PORT = Number(process.env['PORT'] || 3000);

  app.set('trust proxy', 1);

  // Baseline security headers (avoid X-Frame-Options because AI Studio preview runs in iframe)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Only parse JSON bodies so raw binary chunk uploads stream without buffering
  app.use(express.json({ limit: '4mb' }));

  // Mount API routes
  app.use(userRouter);
  app.use(driveRouter);
  app.use(sharingRouter);
  app.use(adminRouter);

  // Health probe
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'CribeBase' });
  });

  // Error handler (sanitized; never leak stack traces or DB internals)
  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Unhandled server error:', err);
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  if (process.env['NODE_ENV'] !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Not Found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CribeBase server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CribeBase server:', err);
  process.exit(1);
});
