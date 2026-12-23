// Small SMTP-over-TLS (port 465) sender using only Node built-ins.
// No external packages or network calls unless SMTP is configured.
import tls from 'node:tls';
import { once } from 'node:events';

const host = process.env.CSCC_SMTP_HOST || 'smtp.gmail.com';
const port = Number(process.env.CSCC_SMTP_PORT || '465');
const sender = process.env.CSCC_SMTP_USER || '';
const appPassword = (process.env.CSCC_SMTP_APP_PASSWORD || '').trim().replaceAll(' ', '');
export const ownerEmail = (process.env.CSCC_OWNER_EMAIL || '').trim();
export const mailEnabled = Boolean(sender && appPassword);
const validAddress = address => typeof address === 'string' && address.length < 255 && /^[^\s@<>\r\n]+@[^\s@<>\r\n]+\.[^\s@<>\r\n]+$/.test(address);

function smtpReader(socket) {
  let buffer = '', queued = [], pending = [], ended = false;
  function deliver(line) { if (pending.length) pending.shift().resolve(line); else queued.push(line); }
  socket.on('data', chunk => {
    buffer += chunk.toString('utf8');
    if (buffer.length > 64 * 1024) { socket.destroy(new Error('SMTP response too large')); return; }
    let i;
    while ((i = buffer.indexOf('\n')) !== -1) {
      deliver(buffer.slice(0, i).replace(/\r$/, '')); buffer = buffer.slice(i + 1);
    }
  });
  function stop(error) {
    ended = true;
    while (pending.length) pending.shift().reject(error);
  }
  socket.on('error', e => stop(e));
  socket.on('close', () => stop(new Error('SMTP connection closed')));
  async function line() {
    if (queued.length) return queued.shift();
    if (ended) throw new Error('SMTP connection closed');
    return new Promise((resolve,reject)=>pending.push({resolve,reject}));
  }
  return async function reply() {
    let code = '', content = '', count=0;
    while (++count < 60) {
      const l = await line();
      if (!/^\d{3}[ -]/.test(l)) throw new Error('Invalid SMTP response');
      if (code && l.slice(0,3) !== code) throw new Error('SMTP response changed code');
      code = l.slice(0,3);content += l + '\n';
      if (l[3] === ' ') return { code:Number(code), content };
    }
    throw new Error('SMTP response too long');
  };
}

export async function sendMail(to, subject, content) {
  if (!mailEnabled) throw new Error('Email delivery not configured');
  if (!validAddress(to) || !validAddress(sender)) throw new Error('Invalid SMTP email address');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid SMTP port');
  if (!/^[\x20-\x7e]{1,150}$/.test(subject)) throw new Error('Invalid email subject');
  const socket = tls.connect({host,port,servername:host, rejectUnauthorized:true});
  socket.setTimeout(12000, () => socket.destroy(new Error('SMTP timeout')));
  const reply = smtpReader(socket);
  function write(line) { if (socket.destroyed) throw new Error('SMTP connection closed'); socket.write(line+'\r\n'); }
  async function cmd(command, expected) {
    write(command); const r=await reply();
    if (!expected.includes(r.code)) {
      if (r.code===535) throw new Error('SMTP authentication rejected (535): Gmail address or Google App Password incorrect.');
      throw new Error(`SMTP rejected command (${r.code})`);
    }
    return r;
  }
  try {
    await once(socket,'secureConnect');
    if ((await reply()).code !== 220) throw new Error('SMTP greeting refused');
    await cmd('EHLO localhost',[250]);
    const basicAuth=Buffer.from(`\0${sender}\0${appPassword}`,'utf8').toString('base64');
    await cmd(`AUTH PLAIN ${basicAuth}`,[235]);
    await cmd(`MAIL FROM:<${sender}>`,[250]);
    await cmd(`RCPT TO:<${to}>`,[250,251]);
    await cmd('DATA',[354]);
    const payload=Buffer.from(content,'utf8').toString('base64').match(/.{1,76}/g)?.join('\r\n')||'';
    const lines=[`Date: ${new Date().toUTCString()}`,`From: <${sender}>`,`To: <${to}>`,`Subject: ${subject}`,
      'MIME-Version: 1.0','Content-Type: text/plain; charset=UTF-8','Content-Transfer-Encoding: base64',
      'X-Auto-Response-Suppress: All','',payload];
    write(lines.join('\r\n') + '\r\n.');
    const result=await reply();
    if(result.code !== 250) throw new Error(`SMTP did not accept message (${result.code})`);
    write('QUIT');
  } finally { socket.end(); }
}
