require('dotenv').config();
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const nodemailer = require('nodemailer');
const csrf = require('csurf');
const path = require('path');
const fs = require('fs');
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false });
const PORT = process.env.PORT || 10000;
const appUrl = (process.env.APP_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const s3Ready = ['R2_ACCOUNT_ID','R2_ACCESS_KEY_ID','R2_SECRET_ACCESS_KEY','R2_BUCKET'].every(k => process.env[k]);
const s3 = s3Ready ? new S3Client({ region: 'auto', endpoint: `https://${process.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`, credentials: { accessKeyId: process.env.R2_ACCESS_KEY_ID, secretAccessKey: process.env.R2_SECRET_ACCESS_KEY } }) : null;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'], fontSrc: ["'self'", 'https://fonts.gstatic.com'], imgSrc: ["'self'", 'data:', 'https:'], scriptSrc: ["'self'"], connectSrc: ["'self'"] } } }));
app.use(morgan('tiny'));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.use(session({ store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }), secret: process.env.SESSION_SECRET || 'development-only-change-this-secret', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 24 * 7 } }));
app.use(csrf());
app.use((req,res,next) => { res.locals.csrfToken = req.csrfToken(); res.locals.user = req.session.user || null; res.locals.flash = req.session.flash || null; delete req.session.flash; next(); });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: 'draft-8', legacyHeaders: false, message: 'Çok fazla deneme. Lütfen daha sonra tekrar dene.' });
const clean = v => String(v || '').trim();
const hashToken = v => crypto.createHash('sha256').update(v).digest('hex');
function flash(req, type, message) { req.session.flash = { type, message }; }
function redirectFlash(req,res,type,message,pathTo='/') { flash(req,type,message); res.redirect(pathTo); }
function requireAuth(req,res,next) { if (!req.session.user) return redirectFlash(req,res,'error','Devam etmek için giriş yap.','/login'); next(); }
function requireVerified(req,res,next) { if (!req.session.user?.email_verified_at) return redirectFlash(req,res,'error','Önce e-posta adresini doğrula.','/verify-notice'); next(); }
function requireAdmin(req,res,next) { if (req.session.user?.role !== 'admin') return res.status(403).render('error',{title:'Erişim reddedildi',message:'Bu sayfaya erişim yetkin yok.'}); next(); }
async function audit(req, action, type=null, target=null, details={}) { try { await pool.query('INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,ip_address,details) VALUES($1,$2,$3,$4,$5,$6)',[req.session.user?.id || null,action,type,target,req.ip,JSON.stringify(details)]); } catch(e) { console.error('audit:',e.message); } }
async function sendMail(to, subject, html) {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) return false;
  const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 465), secure: process.env.SMTP_SECURE !== 'false', auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
  await transporter.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to, subject, html }); return true;
}
async function createToken(table,userId,minutes=60) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query(`INSERT INTO ${table}(user_id,token_hash,expires_at) VALUES($1,$2,NOW()+($3 || ' minutes')::interval)`,[userId,hashToken(token),String(minutes)]);
  return token;
}
async function init() {
  const schema = fs.readFileSync(path.join(__dirname, 'database', 'schema.sql'), 'utf8');
  await pool.query(schema);
  await pool.query(`CREATE TABLE IF NOT EXISTS user_sessions (sid varchar NOT NULL PRIMARY KEY, sess json NOT NULL, expire timestamp(6) NOT NULL); CREATE INDEX IF NOT EXISTS IDX_user_sessions_expire ON user_sessions(expire);`);
  const adminEmail = clean(process.env.INITIAL_ADMIN_EMAIL).toLowerCase();
  if (adminEmail && process.env.INITIAL_ADMIN_PASSWORD) {
    const exists = await pool.query('SELECT id FROM users WHERE email=$1',[adminEmail]);
    if (!exists.rowCount) {
      const pass = await bcrypt.hash(process.env.INITIAL_ADMIN_PASSWORD, 12);
      await pool.query("INSERT INTO users(email,artist_name,full_name,password_hash,role,email_verified_at) VALUES($1,$2,$3,$4,'admin',NOW())",[adminEmail,'Audio Rise',process.env.INITIAL_ADMIN_NAME || 'Audio Rise Admin',pass]);
      console.log('Initial admin account created.');
    }
  }
}

app.get('/', async (req,res) => {
  const stats = await pool.query("SELECT COUNT(*) FILTER (WHERE status='submitted')::int AS pending FROM releases").catch(()=>({rows:[{pending:0}]}));
  res.render('home',{pending:stats.rows[0].pending});
});
app.get('/healthz',(req,res)=>res.json({ok:true,service:'audio-rise'}));
app.get('/register',(req,res)=>res.render('auth',{mode:'register'}));
app.post('/register',authLimiter,async(req,res)=>{
  const email=clean(req.body.email).toLowerCase(), artist=clean(req.body.artist_name), full=clean(req.body.full_name), password=String(req.body.password||'');
  if(!email || !artist || password.length<10) return redirectFlash(req,res,'error','E-posta, sanatçı adı ve en az 10 karakterli şifre gerekli.','/register');
  try {
    const pass=await bcrypt.hash(password,12); const q=await pool.query('INSERT INTO users(email,artist_name,full_name,password_hash) VALUES($1,$2,$3,$4) RETURNING id,email,artist_name,role,email_verified_at',[email,artist,full,pass]);
    const token=await createToken('email_verifications',q.rows[0].id,60*24);
    const sent=await sendMail(email,'Audio Rise e-posta doğrulama',`<p>Hesabını doğrulamak için <a href="${appUrl}/verify/${token}">buraya tıkla</a>. Bağlantı 24 saat geçerlidir.</p>`).catch(e=>{console.error('SMTP:',e.message);return false;});
    if(!sent) console.log(`DEV VERIFICATION LINK: ${appUrl}/verify/${token}`);
    req.session.user=q.rows[0]; await audit(req,'register','user',q.rows[0].id); redirectFlash(req,res,'success',sent?'Doğrulama bağlantısı e-posta adresine gönderildi.':'Hesap açıldı. E-posta servisi henüz yapılandırılmadı; Render loglarında test bağlantısı var.','/verify-notice');
  } catch(e) { if(e.code==='23505') return redirectFlash(req,res,'error','Bu e-posta zaten kayıtlı.','/login'); console.error(e); res.status(500).render('error',{title:'Hata',message:'Kayıt sırasında bir hata oluştu.'}); }
});
app.get('/login',(req,res)=>res.render('auth',{mode:'login'}));
app.post('/login',authLimiter,async(req,res)=>{
  const email=clean(req.body.email).toLowerCase(), password=String(req.body.password||'');
  const q=await pool.query("SELECT id,email,artist_name,full_name,password_hash,role,email_verified_at,status FROM users WHERE email=$1",[email]); const u=q.rows[0];
  if(!u || u.status!=='active' || !(await bcrypt.compare(password,u.password_hash))) return redirectFlash(req,res,'error','E-posta veya şifre hatalı.','/login');
  delete u.password_hash; req.session.regenerate(err=>{ if(err) return res.status(500).send('Session error'); req.session.user=u; req.session.save(()=>res.redirect('/dashboard')); });
});
app.post('/logout',requireAuth,(req,res)=>req.session.destroy(()=>res.redirect('/')));
app.get('/verify-notice',requireAuth,(req,res)=>res.render('notice'));
app.get('/verify/:token',async(req,res)=>{
  const token=hashToken(req.params.token); const q=await pool.query('SELECT id,user_id FROM email_verifications WHERE token_hash=$1 AND used_at IS NULL AND expires_at>NOW()',[token]);
  if(!q.rowCount) return res.status(400).render('error',{title:'Bağlantı geçersiz',message:'Doğrulama bağlantısı geçersiz veya süresi dolmuş.'});
  await pool.query('UPDATE email_verifications SET used_at=NOW() WHERE id=$1',[q.rows[0].id]); await pool.query('UPDATE users SET email_verified_at=NOW() WHERE id=$1',[q.rows[0].user_id]);
  if(req.session.user?.id===q.rows[0].user_id) req.session.user.email_verified_at=new Date().toISOString(); redirectFlash(req,res,'success','E-posta adresin doğrulandı.','/dashboard');
});
app.get('/dashboard',requireAuth,requireVerified,async(req,res)=>{
  const q=await pool.query('SELECT id,title,primary_artist,release_type,status,created_at FROM releases WHERE user_id=$1 ORDER BY created_at DESC',[req.session.user.id]); res.render('dashboard',{releases:q.rows});
});
app.get('/releases/new',requireAuth,requireVerified,(req,res)=>res.render('release-new'));
app.post('/releases',requireAuth,requireVerified,async(req,res)=>{
  const title=clean(req.body.title), artist=clean(req.body.primary_artist), type=clean(req.body.release_type||'single');
  if(!title||!artist||!['single','ep','album','compilation'].includes(type)) return redirectFlash(req,res,'error','Yayın bilgilerini kontrol et.','/releases/new');
  const q=await pool.query('INSERT INTO releases(user_id,title,primary_artist,release_type,genre,language,release_date,explicit_content,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,\'submitted\') RETURNING id',[req.session.user.id,title,artist,type,clean(req.body.genre)||null,clean(req.body.language)||null,clean(req.body.release_date)||null,req.body.explicit_content==='on']);
  await audit(req,'release_submitted','release',q.rows[0].id); redirectFlash(req,res,'success','Yayın bilgileri incelemeye gönderildi. Ses ve kapak dosyası depolaması henüz bağlanmadı.','/dashboard');
});
app.get('/admin',requireAuth,requireVerified,requireAdmin,async(req,res)=>{
  const q=await pool.query(`SELECT r.*,u.email,u.artist_name AS account_artist FROM releases r JOIN users u ON u.id=r.user_id ORDER BY r.created_at DESC`); res.render('admin',{releases:q.rows});
});
app.post('/admin/releases/:id/review',requireAuth,requireVerified,requireAdmin,async(req,res)=>{
  const status=clean(req.body.status), note=clean(req.body.admin_note); if(!['in_review','needs_changes','approved','rejected'].includes(status)) return res.sendStatus(400);
  const q=await pool.query('UPDATE releases SET status=$1,admin_note=$2,reviewed_at=NOW(),reviewed_by=$3,updated_at=NOW() WHERE id=$4 RETURNING id',[status,note||null,req.session.user.id,req.params.id]);
  if(!q.rowCount) return res.sendStatus(404); await audit(req,'release_reviewed','release',Number(req.params.id),{status,note}); redirectFlash(req,res,'success','Yayın durumu güncellendi.','/admin');
});
app.get('/storage/presign',requireAuth,requireVerified,async(req,res)=>{
  if(!s3) return res.status(503).json({error:'R2 storage is not configured'});
  const kind=clean(req.query.kind), name=clean(req.query.name), type=clean(req.query.type);
  const allowed=kind==='audio'?['audio/wav','audio/mpeg','audio/flac','audio/mp4']:kind==='artwork'?['image/jpeg','image/png']:[];
  if(!allowed.includes(type)) return res.status(400).json({error:'Unsupported file type'});
  const ext=path.extname(name).toLowerCase().slice(0,10); const key=`users/${req.session.user.id}/${kind}/${crypto.randomUUID()}${ext}`;
  const command=new (require('@aws-sdk/client-s3').PutObjectCommand)({Bucket:process.env.R2_BUCKET,Key:key,ContentType:type});
  const url=await getSignedUrl(s3,command,{expiresIn:300}); res.json({url,key,expiresIn:300});
});
app.get('/settings',(req,res)=>res.render('settings'));
app.use((err,req,res,next)=>{ if(err.code==='EBADCSRFTOKEN') return res.status(403).render('error',{title:'Güvenlik kontrolü',message:'Form süresi doldu. Sayfayı yenileyip tekrar dene.'}); console.error(err); res.status(500).render('error',{title:'Sunucu hatası',message:'Beklenmeyen bir hata oluştu.'}); });
app.use((req,res)=>res.status(404).render('error',{title:'Sayfa bulunamadı',message:'Aradığın sayfa mevcut değil.'}));
init().then(()=>app.listen(PORT,()=>console.log(`Audio Rise listening on ${PORT}`))).catch(e=>{console.error('Startup failed:',e);process.exit(1)});
