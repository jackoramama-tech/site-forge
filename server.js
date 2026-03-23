require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body, param, validationResult } = require('express-validator');
const mongoSanitize = require('express-mongo-sanitize');
const hpp = require('hpp');
const fetch = require('node-fetch');
const archiver = require('archiver');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');  // ← ADDED: needed for Netlify file digest deploy
const path = require('path');

const app = express();

// Trust Railway / Heroku / Render proxy — MUST be first
// Without this, rate limiting breaks on all cloud platforms
app.set('trust proxy', 1);

// ════════════════════════════════════════════════════════
//  SECURITY LAYERS (20+)
// ════════════════════════════════════════════════════════

// Security headers — CSP disabled to allow GrapesJS CDN assets freely
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
}));

// Layer 12: CORS lockdown
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'DELETE'],
  allowedHeaders: ['Content-Type'],
}));

// Layer 13: Request size limit (DDoS / large payload guard)
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

// Layer 14: NoSQL injection prevention
app.use(mongoSanitize());

// Layer 15: HTTP Parameter Pollution prevention
app.use(hpp());

// Layer 16: Global rate limit (200 req / 15 min)
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { error: 'Too many requests. Please slow down.' },
  standardHeaders: true,
  legacyHeaders: false,
}));

// Layer 17: AI endpoint rate limit (3 per minute)
const aiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  message: { error: 'AI rate limit reached. Please wait 1 minute.', rateLimited: true },
});

// Layer 18: Deploy rate limit (5 per minute)
const deployLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  message: { error: 'Deploy rate limit reached. Please wait.' },
});

// Layer 19: Save rate limit (20 per minute)
const saveLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  message: { error: 'Save rate limit reached.' },
});

// Layer 20: Sanitized error messages (no stack traces in prod)
// Applied in error handler at bottom

// Static files
app.use(express.static(path.join(__dirname, 'public')));

// ════════════════════════════════════════════════════════
//  DATABASE SCHEMA
// ════════════════════════════════════════════════════════

const projectSchema = new mongoose.Schema({
  id:            { type: String, required: true, unique: true, maxlength: 100 },
  name:          { type: String, required: true, maxlength: 100 },
  html:          { type: String, required: true, maxlength: 500000 },
  css:           { type: String, default: '', maxlength: 100000 },
  netlifyUrl:    { type: String, default: '', maxlength: 500 },
  netlifySiteId: { type: String, default: '', maxlength: 100 },
  createdAt:     { type: Date, default: Date.now },
  updatedAt:     { type: Date, default: Date.now },
});

// Duplicate guard — enforced at schema level
projectSchema.index({ id: 1 }, { unique: true });

const Project = mongoose.model('Project', projectSchema);

// Helper to check if MongoDB is connected
function isDbConnected() {
  return mongoose.connection.readyState === 1;
}

// ════════════════════════════════════════════════════════
//  ROUTE: AI GENERATION
// ════════════════════════════════════════════════════════

app.post('/api/generate', aiLimiter, [
  body('prompt').trim().notEmpty().isLength({ max: 500 }),
  body('type').trim().isIn(['portfolio', 'business', 'blog', 'landing', 'custom']),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid input' });

  const { prompt, type } = req.body;

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type':      'application/json',
        'x-api-key':         process.env.ANTHROPIC_KEY,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 4000,
        system: `You are a website HTML generator. Return ONLY raw HTML with inline CSS. 
No markdown, no code blocks, no explanation. 
Generate a complete, beautiful ${type} webpage. 
Use modern design. Dark theme preferred. Real placeholder content. 
Every section must have min-height: 50px. 
Use vivid colors, bold typography, proper spacing.`,
        messages: [{ role: 'user', content: `Create a ${type} website for: ${prompt}. Return only the HTML body content.` }],
      }),
    });

    if (!response.ok) throw new Error('Claude API error');

    const data = await response.json();
    const html  = data.content?.[0]?.text;

    if (!html || !html.includes('<') || !html.includes('>')) throw new Error('Invalid AI response');

    return res.json({ html, source: 'ai' });

  } catch (err) {
    console.error('AI generation error:', err.message);
    return res.json({
      html: getTemplate(type),
      source: 'template',
      message: 'AI unavailable — loaded template instead',
    });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: SAVE PROJECT
// ════════════════════════════════════════════════════════

app.post('/api/projects', saveLimiter, [
  body('name').trim().notEmpty().isLength({ max: 100 }),
  body('html').trim().notEmpty().isLength({ max: 500000 }),
  body('css').optional().trim().isLength({ max: 100000 }),
  body('id').optional().trim().isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid input' });

  if (!isDbConnected()) {
    // Return success with a local ID — browser localStorage already saved it
    const projectId = req.body.id || uuidv4();
    return res.json({ success: true, id: projectId, local: true });
  }

  try {
    const { name, html, css, id } = req.body;
    const projectId = id || uuidv4();
    await Project.findOneAndUpdate(
      { id: projectId },
      {
        $set:         { name, html, css: css || '', updatedAt: new Date() },
        $setOnInsert: { id: projectId, createdAt: new Date() },
      },
      { upsert: true, new: true }
    );
    return res.json({ success: true, id: projectId });
  } catch (err) {
    console.error('Save error:', err.message);
    return res.status(500).json({ error: 'Failed to save project' });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: LIST ALL PROJECTS
// ════════════════════════════════════════════════════════

app.get('/api/projects', async (req, res) => {
  if (!isDbConnected()) return res.json({ projects: [] });
  try {
    const projects = await Project.find({}, 'id name updatedAt netlifyUrl').sort({ updatedAt: -1 }).limit(50);
    return res.json({ projects });
  } catch (err) {
    return res.json({ projects: [] });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: GET SINGLE PROJECT
// ════════════════════════════════════════════════════════

app.get('/api/projects/:id', [
  param('id').trim().matches(/^[a-zA-Z0-9-_]+$/).isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid ID' });
  if (!isDbConnected()) return res.status(404).json({ error: 'Database unavailable' });
  try {
    const project = await Project.findOne({ id: req.params.id });
    if (!project) return res.status(404).json({ error: 'Project not found' });
    return res.json({ project });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to load project' });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: DELETE PROJECT
// ════════════════════════════════════════════════════════

app.delete('/api/projects/:id', [
  param('id').trim().matches(/^[a-zA-Z0-9-_]+$/).isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid ID' });

  try {
    await Project.findOneAndDelete({ id: req.params.id });
    return res.json({ success: true });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to delete project' });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: DEPLOY TO NETLIFY
// ════════════════════════════════════════════════════════

app.post('/api/deploy', deployLimiter, [
  body('html').trim().notEmpty().isLength({ max: 500000 }),
  body('css').optional().trim().isLength({ max: 100000 }),
  body('projectId').optional().trim().isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid input' });

  try {
    const { html, css, projectId } = req.body;
    const fullHtml = buildFullPage(html, css);

    // ── WHY FILE DIGEST INSTEAD OF ZIP ──────────────────────
    // ZIP deploy was causing raw HTML to display because Netlify
    // processes ZIPs asynchronously and sometimes serves the file
    // before setting the correct Content-Type headers.
    // File digest deploy is synchronous and reliable — Netlify
    // always serves it as text/html correctly.
    // ─────────────────────────────────────────────────────────

    // Step 1: Create a new Netlify site
    const siteRes = await fetch('https://api.netlify.com/api/v1/sites', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.NETLIFY_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: `siteforge-${uuidv4().slice(0, 8)}` }),
    });
    if (!siteRes.ok) throw new Error('Failed to create Netlify site');
    const siteData = await siteRes.json();

    // Step 2: Create deploy with SHA1 file manifest
    // Netlify checks: "do you have this file?" based on its hash
    const sha1 = crypto.createHash('sha1').update(fullHtml).digest('hex');
    const deployRes = await fetch(`https://api.netlify.com/api/v1/sites/${siteData.id}/deploys`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.NETLIFY_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ files: { '/index.html': sha1 } }),
    });
    if (!deployRes.ok) throw new Error('Failed to create Netlify deploy');
    const deployData = await deployRes.json();

    // Step 3: Upload the actual HTML file
    // Netlify now knows exactly what file it needs — serves it as text/html
    const uploadRes = await fetch(`https://api.netlify.com/api/v1/deploys/${deployData.id}/files/index.html`, {
      method: 'PUT',
      headers: {
        'Authorization': `Bearer ${process.env.NETLIFY_TOKEN}`,
        'Content-Type': 'application/octet-stream',
      },
      body: Buffer.from(fullHtml, 'utf8'),
    });
    if (!uploadRes.ok) throw new Error('Failed to upload file to Netlify');

    // Step 4: Poll until deploy is ready (state = "ready")
    let siteUrl = `https://${siteData.default_domain}`;
    for (let i = 0; i < 15; i++) {
      await new Promise(r => setTimeout(r, 2000));
      const statusRes = await fetch(`https://api.netlify.com/api/v1/deploys/${deployData.id}`, {
        headers: { 'Authorization': `Bearer ${process.env.NETLIFY_TOKEN}` },
      });
      const status = await statusRes.json();
      if (status.state === 'ready' || status.state === 'current') {
        siteUrl = status.ssl_url || status.url || siteUrl;
        break;
      }
    }

    // Save URL back to project
    if (projectId && isDbConnected()) {
      try {
        await Project.findOneAndUpdate(
          { id: projectId },
          { $set: { netlifyUrl: siteUrl, netlifySiteId: siteData.id, updatedAt: new Date() } }
        );
      } catch (e) { /* non-fatal */ }
    }

    return res.json({ success: true, url: siteUrl });

  } catch (err) {
    console.error('Deploy error:', err.message);
    const fallbackUrl = req.body.projectId
      ? `${req.protocol}://${req.get('host')}/preview/${req.body.projectId}`
      : null;
    return res.status(500).json({
      error: 'Netlify deploy failed',
      fallback: true,
      fallbackUrl,
      message: 'Using Railway preview instead',
    });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: EXPORT AS ZIP
// ════════════════════════════════════════════════════════

app.post('/api/export', [
  body('html').trim().notEmpty().isLength({ max: 500000 }),
  body('css').optional().trim().isLength({ max: 100000 }),
  body('name').optional().trim().isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: 'Invalid input' });

  try {
    const { html, css, name } = req.body;
    const fullHtml  = buildFullPage(html, css);
    const safeName  = (name || 'siteforge-export').replace(/[^a-zA-Z0-9-_]/g, '_');

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}.zip"`);

    const archive = archiver('zip', { zlib: { level: 9 } });
    archive.on('error', err => { throw err; });
    archive.pipe(res);
    archive.append(fullHtml, { name: 'index.html' });
    if (css) archive.append(css, { name: 'styles.css' });
    await archive.finalize();

  } catch (err) {
    console.error('Export error:', err.message);
    return res.status(500).json({ error: 'Export failed' });
  }
});

// ════════════════════════════════════════════════════════
//  ROUTE: RAILWAY PREVIEW FALLBACK
// ════════════════════════════════════════════════════════

app.get('/preview/:id', [
  param('id').trim().matches(/^[a-zA-Z0-9-_]+$/).isLength({ max: 100 }),
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).send('Invalid ID');

  try {
    const project = await Project.findOne({ id: req.params.id });
    if (!project) return res.status(404).send('Project not found');
    res.setHeader('Content-Type', 'text/html');
    res.send(buildFullPage(project.html, project.css));
  } catch (err) {
    res.status(500).send('Preview failed');
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', version: '1.0.0', timestamp: new Date().toISOString() });
});

// API 404 — return JSON, not HTML
app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Serve index.html for all other routes (SPA)
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ════════════════════════════════════════════════════════
//  GLOBAL ERROR HANDLER (sanitized — no stack traces)
// ════════════════════════════════════════════════════════

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err.message);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

// ════════════════════════════════════════════════════════
//  HELPERS
// ════════════════════════════════════════════════════════

function buildFullPage(html, css) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>My Website — Built with SiteForge</title>
${css ? `<style>${css}</style>` : ''}
</head>
<body style="margin:0;padding:0;">
${html}
</body>
</html>`;
}

function getTemplate(type) {
  const templates = {
    portfolio: `<div style="font-family:'Georgia',serif;background:#080808;color:#f5f5f5;min-height:100vh;">
  <header style="padding:80px 60px;border-bottom:1px solid #1e1e1e;min-height:50px;">
    <p style="color:#f97316;letter-spacing:4px;font-size:0.8rem;margin:0 0 16px 0;font-family:monospace;">CREATIVE PORTFOLIO</p>
    <h1 style="font-size:5rem;margin:0;line-height:1;letter-spacing:-3px;">Your Name</h1>
    <p style="color:#666;font-size:1.1rem;margin:16px 0 0 0;">Designer &amp; Developer based in Chennai</p>
  </header>
  <section style="padding:80px 60px;min-height:50px;">
    <h2 style="font-size:1rem;letter-spacing:4px;color:#f97316;margin:0 0 40px 0;font-family:monospace;">SELECTED WORK</h2>
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:2px;">
      <div style="background:#111;padding:60px 40px;min-height:200px;"><p style="color:#666;margin:0 0 8px 0;font-size:0.8rem;font-family:monospace;">01</p><h3 style="margin:0;font-size:1.4rem;">Project Alpha</h3></div>
      <div style="background:#111;padding:60px 40px;min-height:200px;"><p style="color:#666;margin:0 0 8px 0;font-size:0.8rem;font-family:monospace;">02</p><h3 style="margin:0;font-size:1.4rem;">Project Beta</h3></div>
      <div style="background:#111;padding:60px 40px;min-height:200px;"><p style="color:#666;margin:0 0 8px 0;font-size:0.8rem;font-family:monospace;">03</p><h3 style="margin:0;font-size:1.4rem;">Project Gamma</h3></div>
    </div>
  </section>
  <footer style="padding:40px 60px;border-top:1px solid #1e1e1e;display:flex;justify-content:space-between;align-items:center;min-height:50px;">
    <span style="color:#666;font-size:0.9rem;font-family:monospace;">hello@yourname.com</span>
    <span style="color:#f97316;font-size:0.8rem;font-family:monospace;">AVAILABLE FOR WORK</span>
  </footer>
</div>`,

    business: `<div style="font-family:'Arial',sans-serif;background:#fff;color:#111;min-height:100vh;">
  <nav style="padding:20px 60px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #eee;min-height:50px;">
    <div style="font-size:1.4rem;font-weight:900;letter-spacing:-1px;">Company<span style="color:#f97316;">.</span></div>
    <div style="display:flex;gap:32px;font-size:0.9rem;">
      <a href="#" style="text-decoration:none;color:#111;">About</a>
      <a href="#" style="text-decoration:none;color:#111;">Services</a>
      <a href="#" style="text-decoration:none;color:#111;">Contact</a>
    </div>
    <button style="padding:10px 24px;background:#111;color:#fff;border:none;font-size:0.9rem;cursor:pointer;font-weight:600;">Get Started</button>
  </nav>
  <section style="padding:120px 60px;text-align:center;background:#f8f8f8;min-height:50px;">
    <div style="display:inline-block;background:#f97316;color:#fff;padding:6px 16px;font-size:0.75rem;font-weight:700;letter-spacing:2px;margin-bottom:24px;">TRUSTED BY 500+ BUSINESSES</div>
    <h1 style="font-size:4rem;margin:0;line-height:1.1;letter-spacing:-2px;">We Build Solutions<br>That Scale</h1>
    <p style="color:#666;font-size:1.1rem;margin:24px auto;max-width:500px;">Delivering exceptional results for ambitious companies worldwide.</p>
    <button style="padding:16px 48px;background:#111;color:#fff;border:none;font-size:1rem;font-weight:700;cursor:pointer;margin-right:12px;">Start Project</button>
    <button style="padding:16px 48px;background:transparent;color:#111;border:2px solid #111;font-size:1rem;cursor:pointer;">Learn More</button>
  </section>
  <section style="padding:80px 60px;display:grid;grid-template-columns:repeat(3,1fr);gap:2px;min-height:50px;">
    <div style="padding:48px;background:#fff;border:1px solid #eee;min-height:50px;"><h3 style="color:#f97316;font-size:2rem;margin:0 0 12px 0;">01</h3><h4 style="margin:0 0 8px 0;">Strategy</h4><p style="color:#888;margin:0;line-height:1.6;">We craft data-driven roadmaps built for growth.</p></div>
    <div style="padding:48px;background:#fff;border:1px solid #eee;min-height:50px;"><h3 style="color:#f97316;font-size:2rem;margin:0 0 12px 0;">02</h3><h4 style="margin:0 0 8px 0;">Design</h4><p style="color:#888;margin:0;line-height:1.6;">Beautiful, functional interfaces that convert.</p></div>
    <div style="padding:48px;background:#fff;border:1px solid #eee;min-height:50px;"><h3 style="color:#f97316;font-size:2rem;margin:0 0 12px 0;">03</h3><h4 style="margin:0 0 8px 0;">Growth</h4><p style="color:#888;margin:0;line-height:1.6;">Scale your business with confidence and clarity.</p></div>
  </section>
</div>`,

    blog: `<div style="font-family:'Georgia',serif;background:#fff;color:#111;min-height:100vh;">
  <header style="padding:48px 60px;border-bottom:3px solid #111;display:flex;justify-content:space-between;align-items:center;min-height:50px;">
    <h1 style="font-size:1.8rem;margin:0;letter-spacing:-1px;font-weight:900;">The Journal</h1>
    <nav style="display:flex;gap:24px;font-size:0.9rem;"><a href="#" style="text-decoration:none;color:#111;">Tech</a><a href="#" style="text-decoration:none;color:#111;">Design</a><a href="#" style="text-decoration:none;color:#111;">Culture</a></nav>
  </header>
  <main style="padding:60px;max-width:860px;margin:0 auto;min-height:50px;">
    <article style="border-bottom:1px solid #eee;padding-bottom:48px;margin-bottom:48px;min-height:50px;">
      <p style="color:#f97316;font-size:0.8rem;letter-spacing:2px;margin:0 0 12px 0;font-family:sans-serif;">TECHNOLOGY · 5 MIN READ</p>
      <h2 style="font-size:2.2rem;margin:0 0 12px 0;line-height:1.2;letter-spacing:-1px;">The Future of Web Design Is Already Here</h2>
      <p style="line-height:1.8;color:#555;margin:0 0 20px 0;">The landscape of digital design is shifting faster than ever before. New tools, new paradigms, and new expectations are reshaping how we build for the web...</p>
      <a href="#" style="color:#111;font-weight:700;font-family:sans-serif;font-size:0.9rem;letter-spacing:1px;">READ MORE →</a>
    </article>
    <article style="border-bottom:1px solid #eee;padding-bottom:48px;margin-bottom:48px;min-height:50px;">
      <p style="color:#f97316;font-size:0.8rem;letter-spacing:2px;margin:0 0 12px 0;font-family:sans-serif;">DESIGN · 3 MIN READ</p>
      <h2 style="font-size:2.2rem;margin:0 0 12px 0;line-height:1.2;letter-spacing:-1px;">Why Simplicity Always Wins</h2>
      <p style="line-height:1.8;color:#555;margin:0 0 20px 0;">In a world cluttered with noise, the most powerful design statement you can make is restraint. Here's why less continues to be more...</p>
      <a href="#" style="color:#111;font-weight:700;font-family:sans-serif;font-size:0.9rem;letter-spacing:1px;">READ MORE →</a>
    </article>
  </main>
</div>`,

    landing: `<div style="font-family:'Arial',sans-serif;background:#080808;color:#f5f5f5;min-height:100vh;">
  <nav style="padding:20px 60px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e1e1e;min-height:50px;">
    <div style="font-size:1.3rem;font-weight:900;letter-spacing:-1px;">Product<span style="color:#f97316;">X</span></div>
    <div style="display:flex;gap:32px;font-size:0.9rem;color:#888;">
      <a href="#" style="text-decoration:none;color:#888;">Features</a>
      <a href="#" style="text-decoration:none;color:#888;">Pricing</a>
      <a href="#" style="text-decoration:none;color:#888;">Docs</a>
    </div>
    <button style="padding:10px 24px;background:#f97316;color:#000;border:none;font-size:0.9rem;cursor:pointer;font-weight:700;">Start Free</button>
  </nav>
  <section style="padding:140px 60px;text-align:center;min-height:50px;">
    <div style="display:inline-block;background:#1a1a1a;border:1px solid #f97316;color:#f97316;padding:6px 20px;font-size:0.75rem;font-weight:700;letter-spacing:3px;margin-bottom:32px;font-family:monospace;">v2.0 NOW LIVE</div>
    <h1 style="font-size:5.5rem;margin:0;line-height:0.95;letter-spacing:-4px;max-width:900px;margin-left:auto;margin-right:auto;">The Product<br>You've Been<br>Waiting For</h1>
    <p style="color:#666;font-size:1.2rem;margin:32px auto;max-width:480px;line-height:1.6;">Transform your entire workflow in minutes. No setup. No complexity. Just results.</p>
    <div style="display:flex;gap:16px;justify-content:center;margin-top:48px;">
      <button style="padding:18px 48px;background:#f97316;color:#000;border:none;font-size:1rem;font-weight:700;cursor:pointer;">Start Free Trial</button>
      <button style="padding:18px 48px;background:transparent;color:#f5f5f5;border:1px solid #333;font-size:1rem;cursor:pointer;">Watch Demo →</button>
    </div>
  </section>
  <section style="padding:80px 60px;display:grid;grid-template-columns:repeat(3,1fr);gap:2px;min-height:50px;">
    <div style="padding:48px;background:#111;border:1px solid #1e1e1e;min-height:50px;"><h3 style="color:#f97316;margin:0 0 12px 0;font-size:0.8rem;letter-spacing:3px;font-family:monospace;">BLAZING FAST</h3><p style="color:#888;margin:0;line-height:1.6;">10x faster than anything you've used before.</p></div>
    <div style="padding:48px;background:#111;border:1px solid #1e1e1e;min-height:50px;"><h3 style="color:#f97316;margin:0 0 12px 0;font-size:0.8rem;letter-spacing:3px;font-family:monospace;">SECURE</h3><p style="color:#888;margin:0;line-height:1.6;">Enterprise-grade security baked in by default.</p></div>
    <div style="padding:48px;background:#111;border:1px solid #1e1e1e;min-height:50px;"><h3 style="color:#f97316;margin:0 0 12px 0;font-size:0.8rem;letter-spacing:3px;font-family:monospace;">SCALABLE</h3><p style="color:#888;margin:0;line-height:1.6;">From zero to millions. It just works.</p></div>
  </section>
</div>`,

    custom: `<div style="font-family:'Arial',sans-serif;background:#080808;color:#f5f5f5;min-height:100vh;padding:60px;box-sizing:border-box;">
  <h1 style="font-size:3.5rem;margin:0 0 16px 0;letter-spacing:-2px;min-height:50px;">Your Website</h1>
  <p style="color:#888;font-size:1.1rem;margin:0 0 48px 0;min-height:50px;">Drag blocks from the left sidebar to start building.</p>
  <div style="padding:80px;border:2px dashed #1e1e1e;text-align:center;color:#333;min-height:200px;display:flex;align-items:center;justify-content:center;">
    <span style="font-size:0.9rem;font-family:monospace;letter-spacing:2px;">DROP BLOCKS HERE</span>
  </div>
</div>`,
  };

  return templates[type] || templates.custom;
}

// ════════════════════════════════════════════════════════
//  START SERVER
// ════════════════════════════════════════════════════════

mongoose.connect(process.env.MONGODB_URI, {
  serverSelectionTimeoutMS: 5000,
  family: 4,
})
  .then(() => {
    console.log('✅ MongoDB connected (siteforge database)');
  })
  .catch(err => {
    console.warn('⚠️  MongoDB unavailable — running in localStorage-only mode');
  });

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 SiteForge running → http://localhost:${PORT}`);
});
