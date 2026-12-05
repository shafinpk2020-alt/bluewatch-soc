'use strict';

const path=require('node:path');
const express=require('express');
const session=require('express-session');
const config=require('./config');
require('./db');

if (config.sessionSecret.length<32||config.sessionSecret==='generated-by-setup-admin') {
  console.error('Create an admin account first with npm run setup-admin; this also generates a private session secret.');
  process.exit(1);
}

const app=express();
const cookieName='bluewatch.sid';
app.disable('x-powered-by');
app.use((req,res,next)=>{
  res.set({
    'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','Cache-Control':'no-store',
    'Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
  });
  next();
});
app.use(express.json({ limit:'16kb' }));
app.use((req,_res,next)=>{ if (!req.body||typeof req.body!=='object'||Array.isArray(req.body)) req.body={}; next(); });
app.use(session({
  name:cookieName,secret:config.sessionSecret,resave:false,saveUninitialized:false,
  cookie:{ httpOnly:true,secure:config.sessionCookieSecure,sameSite:'lax',maxAge:2*60*60*1000,path:'/' }
}));

app.use('/api/auth',require('./routes/auth'));
app.use('/api/dashboard',require('./routes/admin'));
app.use('/api/events',require('./routes/events'));
app.use('/api/alerts',require('./routes/alerts'));
app.use('/api/settings',require('./routes/settings'));
app.use('/api/reports',require('./routes/reports'));
app.use('/api/threats',require('./routes/threats'));
app.use('/api/incidents',require('./routes/incidents'));
app.use('/api/network',require('./routes/network'));
app.use('/api/intel',require('./routes/intel'));
app.use('/api/users',require('./routes/users'));
app.use('/api/system',require('./routes/system'));
app.use('/api/search',require('./routes/search'));
app.use('/api',require('./routes/misc'));
const exportRoutes=require('./routes/export');
app.use('/export.csv',exportRoutes);
app.use('/export.pdf',exportRoutes.pdf);
const sendApp=(req,res)=>req.session.adminId?res.sendFile(path.join(config.publicDir,'index.html')):res.redirect('/login.html');
app.get('/',sendApp);
app.get('/index.html',sendApp);
app.get('/login',(req,res)=>res.redirect('/login.html'));
app.get('/login.html',(req,res)=>req.session.adminId?res.redirect('/'):res.sendFile(path.join(config.publicDir,'login.html')));
app.use(express.static(config.publicDir,{ index:false,etag:false,maxAge:0 }));
app.use((req,res)=>req.path.startsWith('/api/')?res.status(404).json({error:'API route not found.'}):res.status(404).send('Page not found.'));
app.use((error,_req,res,_next)=>{
  if (res.headersSent) return;
  if (error?.type==='entity.parse.failed') return res.status(400).json({ error:'Malformed JSON request body.' });
  if (error?.type==='entity.too.large') return res.status(413).json({ error:'Request payload is too large.' });
  console.error('[BlueWatch error]',error?.message||error);
  res.status(500).json({ error:'BlueWatch could not complete that request.' });
});

if (require.main===module) {
  const server=app.listen(config.port,config.host,()=>console.log(`BlueWatch is ready at http://${config.host}:${config.port}`));
  for (const signal of ['SIGINT','SIGTERM']) process.on(signal,()=>server.close(()=>process.exit(0)));
}
module.exports=app;
