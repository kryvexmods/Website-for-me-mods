const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const cookieSession = require('cookie-session'), bcrypt = require('bcryptjs'), multer = require('multer');
const Database = require('better-sqlite3'), nodemailer = require('nodemailer');
const crypto = require('crypto'), fs = require('fs'), path = require('path');

const PROD = process.env.NODE_ENV === 'production';
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const BASE = process.env.BASE_URL || 'http://localhost:3000';
const ADMIN = (process.env.ADMIN_EMAIL || '').toLowerCase();
if (PROD && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) throw new Error('Configura SESSION_SECRET con al menos 32 caracteres');
fs.mkdirSync(path.join(DATA, 'files'), { recursive: true });
fs.mkdirSync(path.join(DATA, 'tmp'), { recursive: true });

const db = new Database(path.join(DATA, 'app.db'));
db.pragma('journal_mode = WAL'); db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, hash TEXT, verified INT DEFAULT 0, role TEXT DEFAULT 'user', token TEXT, created INT, pwv INT DEFAULT 0, rtoken TEXT, rexp INT);
CREATE TABLE IF NOT EXISTS mods(id INTEGER PRIMARY KEY, title TEXT, cat TEXT, descr TEXT, author_id INT REFERENCES users(id) ON DELETE CASCADE, status TEXT DEFAULT 'pending', downloads INT DEFAULT 0, created INT);
CREATE TABLE IF NOT EXISTS tos(user_id INT, file_id INT, version TEXT, at INT);
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, mod_id INT REFERENCES mods(id) ON DELETE CASCADE, folder TEXT, name TEXT, stored TEXT, size INT, sha256 TEXT);`);

for (const c of ['pwv INT DEFAULT 0', 'rtoken TEXT', 'rexp INT']) { try { db.exec('ALTER TABLE users ADD COLUMN ' + c); } catch (e) {} }
const CATS = ['Gráficos', 'Vehículos', 'Scripts', 'Jugabilidad', 'Herramientas', 'Mapas'];
const EXT = new Set(['.zip', '.rar', '.7z', '.asi', '.dll', '.ytd', '.ydr', '.yft', '.ymap', '.ytyp', '.xml', '.meta', '.dat', '.ini', '.cfg', '.lua', '.cs', '.txt', '.md', '.png', '.jpg', '.jpeg', '.rpf']);
const GU = process.env.GMAIL_USER, GP = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s/g, '');
const mailer = GU && GP ? nodemailer.createTransport({ service: 'gmail', auth: { user: GU, pass: GP } })
  : process.env.SMTP_URL ? nodemailer.createTransport(process.env.SMTP_URL) : null;
const FROM = process.env.MAIL_FROM || (GU ? `KryvexMods <${GU}>` : undefined);
if (mailer) mailer.verify().then(() => console.log('Correo listo'), e => console.error('Correo NO configurado bien:', e.message));
else console.log('Sin correo configurado: los enlaces saldrán en esta consola');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { useDefaults: true, directives: {
  'script-src': ["'self'", 'https://challenges.cloudflare.com'],
  'style-src': ["'self'"],
  'frame-src': ['https://challenges.cloudflare.com'],
  'connect-src': ["'self'", 'https://challenges.cloudflare.com'] } } }));
app.use(express.json({ limit: '50kb' }));
app.use(cookieSession({ name: 's', secret: process.env.SESSION_SECRET || 'solo-desarrollo', httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: 7 * 864e5 }));
// Anti-CSRF: toda escritura debe llevar esta cabecera (un formulario externo no puede enviarla)
app.use((req, res, next) => (req.method === 'GET' || req.get('X-Requested-With') === 'garaje') ? next() : res.status(403).json({ error: 'Petición no válida' }));
app.use('/api/register', rateLimit({ windowMs: 36e5, limit: 10 }));
app.use('/api/mods', rateLimit({ windowMs: 36e5, limit: 120 }));
app.use('/api/files', rateLimit({ windowMs: 36e5, limit: 300 }));
app.use('/api/login', rateLimit({ windowMs: 9e5, limit: 15 }));
app.use(['/api/forgot', '/api/resend', '/api/reset'], rateLimit({ windowMs: 36e5, limit: 8 }));

const me = req => { if (!req.session || !req.session.uid) return null;
  const u = db.prepare('SELECT id,email,name,verified,role,pwv FROM users WHERE id=?').get(req.session.uid);
  if (!u || u.pwv !== req.session.pwv) return null; // al cambiar la contraseña se cierran las demás sesiones
  delete u.pwv; return u; };
const sendMail = (to, subject, text, devLog) => {
  if (mailer) mailer.sendMail({ from: FROM, to, subject, text }).catch(e => console.error('Correo:', e.message));
  else console.log('[DEV]', devLog); };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const need = (cond) => (req, res, next) => { const u = me(req); req.user = u;
  if (!u) return res.status(401).json({ error: 'Inicia sesión' });
  if (cond === 'verified' && !u.verified) return res.status(403).json({ error: 'Verifica tu correo primero' });
  if (cond === 'admin' && u.role !== 'admin') return res.status(403).json({ error: 'Solo administradores' });
  next(); };
const clean = (s, n) => String(s || '').trim().slice(0, n);
const canSee = (m, u) => m.status === 'approved' || (u && (u.role === 'admin' || u.id === m.author_id));

// ---- Cuentas ----
app.post('/api/register', async (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase(), name = clean(req.body.name, 40), pw = String(req.body.password || '');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || name.length < 2 || pw.length < 8) return res.status(400).json({ error: 'Revisa correo, nombre (2+) y contraseña (8+)' });
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'Ese correo ya está registrado' });
  const token = crypto.randomBytes(24).toString('hex');
  db.prepare('INSERT INTO users(email,name,hash,role,token,created) VALUES(?,?,?,?,?,?)').run(email, name, await bcrypt.hash(pw, 12), email === ADMIN ? 'admin' : 'user', token, Date.now());
  const link = `${BASE}/api/verify?token=${token}`;
  sendMail(email, 'Verifica tu cuenta', `Hola ${name}, confirma tu correo aquí: ${link}`, 'Enlace de verificación: ' + link);
  res.json({ ok: true });
});
app.get('/api/verify', (req, res) => {
  const r = db.prepare('UPDATE users SET verified=1, token=NULL WHERE token=? AND token IS NOT NULL').run(clean(req.query.token, 64));
  res.redirect(r.changes ? '/?verificado=1' : '/?verificado=0');
});
app.post('/api/login', async (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(clean(req.body.email, 120).toLowerCase());
  const ok = await bcrypt.compare(String(req.body.password || ''), u ? u.hash : '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidi');
  if (!u || !ok) return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
  req.session = { uid: u.id, pwv: u.pwv }; res.json({ ok: true });
});
app.post('/api/resend', need(), (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!u.verified) { const token = crypto.randomBytes(24).toString('hex'); db.prepare('UPDATE users SET token=? WHERE id=?').run(token, u.id);
    const link = `${BASE}/api/verify?token=${token}`; sendMail(u.email, 'Verifica tu cuenta', `Confirma tu correo aquí: ${link}`, 'Enlace de verificación: ' + link); }
  res.json({ ok: true });
});
// Recuperación de contraseña: la respuesta es siempre la misma exista o no el correo (evita averiguar quién está registrado)
app.post('/api/forgot', (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(clean(req.body.email, 120).toLowerCase());
  if (u) { const token = crypto.randomBytes(32).toString('hex');
    db.prepare('UPDATE users SET rtoken=?, rexp=? WHERE id=?').run(sha(token), Date.now() + 36e5, u.id); // solo se guarda el hash del token
    const link = `${BASE}/#reset=${token}`;
    sendMail(u.email, 'Restablece tu contraseña', `Hola ${u.name}, usa este enlace para elegir una contraseña nueva (válido 1 hora): ${link}\n\nSi no lo pediste tú, ignora este correo.`, 'Enlace de recuperación: ' + link); }
  res.json({ ok: true });
});
app.post('/api/reset', async (req, res) => {
  const pw = String(req.body.password || ''), token = clean(req.body.token, 80);
  if (pw.length < 8) return res.status(400).json({ error: 'La contraseña necesita 8 caracteres o más' });
  const u = token && db.prepare('SELECT id FROM users WHERE rtoken=? AND rexp>?').get(sha(token), Date.now());
  if (!u) return res.status(400).json({ error: 'El enlace no es válido o ha caducado. Pide uno nuevo.' });
  db.prepare('UPDATE users SET hash=?, pwv=pwv+1, rtoken=NULL, rexp=NULL, verified=1, token=NULL WHERE id=?').run(await bcrypt.hash(pw, 12), u.id);
  req.session = null; res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { req.session = null; res.json({ ok: true }); });
app.get('/api/me', (req, res) => res.json({ user: me(req), cats: CATS, ts: process.env.TURNSTILE_SITEKEY || '' }));

// ---- Mods ----
app.get('/api/mods', (req, res) => {
  const u = me(req), q = `%${clean(req.query.q, 60)}%`, cat = clean(req.query.cat, 20);
  const rows = db.prepare(`SELECT m.id,m.title,m.cat,m.descr,m.status,m.downloads,m.author_id,u.name author,(SELECT COUNT(*) FROM files f WHERE f.mod_id=m.id) nfiles
    FROM mods m JOIN users u ON u.id=m.author_id WHERE (m.title LIKE ? OR m.descr LIKE ?) AND (?='' OR m.cat=?) ORDER BY ${req.query.sort === 'dl' ? 'm.downloads' : 'm.created'} DESC`).all(q, q, cat, cat);
  res.json(rows.filter(m => canSee(m, u)));
});
app.get('/api/mods/:id', (req, res) => {
  const u = me(req), m = db.prepare('SELECT m.*,u.name author FROM mods m JOIN users u ON u.id=m.author_id WHERE m.id=?').get(req.params.id);
  if (!m || !canSee(m, u)) return res.status(404).json({ error: 'No existe' });
  m.files = db.prepare('SELECT id,folder,name,size,sha256 FROM files WHERE mod_id=? ORDER BY folder,name').all(m.id);
  m.canEdit = !!u && (u.role === 'admin' || u.id === m.author_id);
  res.json(m);
});
app.post('/api/mods', need('verified'), (req, res) => {
  const title = clean(req.body.title, 80), descr = clean(req.body.descr, 1500), cat = req.body.cat;
  if (title.length < 3 || !CATS.includes(cat)) return res.status(400).json({ error: 'Título (3+) y categoría válidos' });
  const r = db.prepare('INSERT INTO mods(title,cat,descr,author_id,status,created) VALUES(?,?,?,?,?,?)').run(title, cat, descr, req.user.id, req.user.role === 'admin' ? 'approved' : 'pending', Date.now());
  res.json({ id: r.lastInsertRowid });
});
app.post('/api/mods/:id/approve', need('admin'), (req, res) => { db.prepare("UPDATE mods SET status=? WHERE id=?").run(req.body.approve === false ? 'pending' : 'approved', req.params.id); res.json({ ok: true }); });
app.delete('/api/mods/:id', need('verified'), (req, res) => {
  const m = db.prepare('SELECT * FROM mods WHERE id=?').get(req.params.id);
  if (!m || (req.user.role !== 'admin' && m.author_id !== req.user.id)) return res.status(404).json({ error: 'No existe' });
  db.prepare('SELECT stored FROM files WHERE mod_id=?').all(m.id).forEach(f => fs.rmSync(path.join(DATA, 'files', f.stored), { force: true }));
  db.prepare('DELETE FROM mods WHERE id=?').run(m.id); res.json({ ok: true });
});

// ---- Archivos y carpetas ----
const upload = multer({ dest: path.join(DATA, 'tmp'), limits: { fileSize: 200 * 1024 * 1024, files: 1 },
  fileFilter: (req, f, cb) => cb(EXT.has(path.extname(f.originalname).toLowerCase()) ? null : new Error('Tipo de archivo no permitido')) });
const cleanFolder = s => clean(s, 120).replace(/\\/g, '/').split('/').map(p => p.replace(/[^\w .-]/g, '').trim()).filter(p => p && p !== '..' && p !== '.').join('/');
app.post('/api/mods/:id/files', need('verified'), (req, res) => {
  // Comprueba permisos antes de aceptar hasta 200 MB de datos.
  const m = db.prepare('SELECT * FROM mods WHERE id=?').get(req.params.id);
  if (!m || (req.user.role !== 'admin' && m.author_id !== req.user.id)) return res.status(404).json({ error: 'No existe' });
  upload.single('file')(req, res, async err => {
    const f = req.file;
    if (err || !f) return res.status(400).json({ error: err ? err.message : 'Falta el archivo' });
    const drop = () => fs.rmSync(f.path, { force: true });
    try {
      // Hash en streaming: evita cargar el archivo completo en memoria.
      const digest = crypto.createHash('sha256');
      await new Promise((resolve, reject) => {
        const stream = fs.createReadStream(f.path);
        stream.on('data', chunk => digest.update(chunk));
        stream.on('error', reject);
        stream.on('end', resolve);
      });
      const hash = digest.digest('hex'), stored = crypto.randomBytes(24).toString('hex');
      const destination = path.join(DATA, 'files', stored);
      fs.renameSync(f.path, destination);
      try {
        db.prepare('INSERT INTO files(mod_id,folder,name,stored,size,sha256) VALUES(?,?,?,?,?,?)')
          .run(m.id, cleanFolder(req.body.folder), path.basename(f.originalname).replace(/[^\w .()-]/g, '_'), stored, f.size, hash);
        if (req.user.role !== 'admin') db.prepare("UPDATE mods SET status='pending' WHERE id=?").run(m.id);
      } catch (dbErr) { fs.rmSync(destination, { force: true }); throw dbErr; }
      res.json({ ok: true });
    } catch (e) { drop(); console.error('Error guardando archivo:', e.message); res.status(500).json({ error: 'No se pudo guardar el archivo' }); }
  });
});
app.delete('/api/files/:id', need('verified'), (req, res) => {
  const f = db.prepare('SELECT f.*,m.author_id FROM files f JOIN mods m ON m.id=f.mod_id WHERE f.id=?').get(req.params.id);
  if (!f || (req.user.role !== 'admin' && f.author_id !== req.user.id)) return res.status(404).json({ error: 'No existe' });
  fs.rmSync(path.join(DATA, 'files', f.stored), { force: true }); db.prepare('DELETE FROM files WHERE id=?').run(f.id); res.json({ ok: true });
});
// Descarga en 3 pasos: aceptar términos + captcha de Cloudflare -> ticket de un solo uso (2 min) -> descarga
const TOS_VERSION = '2026-12', tickets = new Map();
setInterval(() => { const n = Date.now(); for (const [k, t] of tickets) if (t.exp < n) tickets.delete(k); }, 6e4).unref();
async function humanOk(token, ip) {
  const secret = process.env.TURNSTILE_SECRET;
  if (!secret) return !PROD; // en desarrollo sin claves se omite; en producción se exige
  if (!token) return false;
  try { const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ secret, response: String(token), remoteip: ip || '' }) });
    return !!(await r.json()).success; } catch (e) { return false; }
}
app.use('/api/files/:id/ticket', rateLimit({ windowMs: 36e5, limit: 60 }));
app.post('/api/files/:id/ticket', need('verified'), async (req, res) => {
  const f = db.prepare('SELECT f.id,m.status,m.author_id FROM files f JOIN mods m ON m.id=f.mod_id WHERE f.id=?').get(req.params.id);
  if (!f || !canSee(f, req.user)) return res.status(404).json({ error: 'No existe' });
  if (req.body.accepted !== true) return res.status(400).json({ error: 'Debes aceptar los términos y condiciones' });
  if (!(await humanOk(req.body.cf, req.ip))) return res.status(400).json({ error: 'No se pudo verificar que eres humano. Inténtalo de nuevo.' });
  db.prepare('INSERT INTO tos(user_id,file_id,version,at) VALUES(?,?,?,?)').run(req.user.id, f.id, TOS_VERSION, Date.now());
  const t = crypto.randomBytes(24).toString('hex'); tickets.set(t, { file: f.id, user: req.user.id, exp: Date.now() + 12e4 });
  res.json({ ticket: t });
});
app.get('/api/files/:id/download', need('verified'), (req, res) => {
  const t = tickets.get(String(req.query.t || ''));
  if (!t || t.exp < Date.now() || t.file !== Number(req.params.id) || t.user !== req.user.id) return res.status(403).send('Descarga no autorizada. Vuelve a la página del mod y pulsa Descargar.');
  tickets.delete(req.query.t); // un solo uso
  const f = db.prepare('SELECT f.*,m.status,m.author_id FROM files f JOIN mods m ON m.id=f.mod_id WHERE f.id=?').get(req.params.id);
  if (!f || !canSee(f, req.user)) return res.status(404).end();
  db.prepare('UPDATE mods SET downloads=downloads+1 WHERE id=?').run(f.mod_id);
  const diskPath = path.join(DATA, 'files', f.stored);
  if (!fs.existsSync(diskPath)) return res.status(404).send('El archivo ya no está disponible.');
  res.set('X-Content-Type-Options', 'nosniff').download(diskPath, f.name, err => { if (err && !res.headersSent) res.status(500).end('No se pudo iniciar la descarga.'); });
});

app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (req, res) => res.status(404).json({ error: 'No encontrado' }));
app.listen(process.env.PORT || 3000, () => console.log('KryvexMods en', BASE));
