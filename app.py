import os, ssl, time, sqlite3, json, imaplib, smtplib, hashlib, secrets, sys, getpass
import threading, re, ipaddress, socket
from pathlib import Path
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime
from zoneinfo import ZoneInfo
from email import policy, message_from_bytes
from email.message import EmailMessage
from typing import Literal
from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

root = Path(os.getenv('DATA', 'state'))
os.umask(0o077)
root.mkdir(exist_ok=True)
key = root/'key'
if not key.exists():
    with key.open('xb') as f:
        f.write(Fernet.generate_key())
cipher = Fernet(key.read_bytes())

@contextmanager
def db():
    con = sqlite3.connect(root/'state.sqlite', timeout=15)
    try:
        with con:
            yield con
    finally:
        con.close()

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, hash BLOB, config TEXT, creds BLOB);
    CREATE TABLE IF NOT EXISTS cursors(owner TEXT, folder TEXT, epoch TEXT, last INTEGER, PRIMARY KEY(owner,folder));
    CREATE TABLE IF NOT EXISTS status(owner TEXT, item TEXT, info TEXT, PRIMARY KEY(owner,item));
    """)

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True, str_max_length=256)

class Box(Model):
    host: str = Field(pattern=r'^[A-Za-z0-9.-]+$')
    login: str = Field(min_length=1, pattern=r'^[^\x00-\x1f]+$')
    spam: str = Field(min_length=1, pattern=r'^[ -~]+$')

    @model_validator(mode='after')
    def target(self):
        if self.spam.upper() == 'INBOX':
            raise ValueError('Spamziel')
        return self

class Condition(Model):
    field: Literal['From','Subject','To','Reply-To','List-Id']
    op: Literal['enthält','enthält nicht','gleich','endet mit']
    value: str = Field(min_length=1)

class Rule(Model):
    name: str = Field(min_length=1)
    account: str = ''
    mode: Literal['alle','eine']
    action: Literal['Spam','Erlauben','Punkte']
    points: int = Field(ge=-100, le=100)
    conditions: list[Condition] = Field(min_length=1)

class Config(Model):
    version: Literal[1] = 1
    simulation: bool = True
    boxes: list[Box] = Field(default_factory=list,max_length=20)
    rules: list[Rule] = []
    threshold: int = Field(default=50,ge=1,le=500)
    smtp: str = Field(default='',pattern=r'^[A-Za-z0-9.-]*$')
    sender: str = ''
    recipient: str = ''
    hour: int = Field(default=7,ge=0,le=23)

    @model_validator(mode='after')
    def check(self):
        if len(set(b.login for b in self.boxes)) != len(self.boxes):
            raise ValueError('Doppelt')
        if self.smtp and not all(re.fullmatch(r'[\w.+%-]+@[\w.-]+',s) for s in (self.sender,self.recipient)):
            raise ValueError('Adresse')
        return self

def decide(cfg, box, msg):
    points, reasons = 0, []
    for rule in cfg.rules:
        if rule.account and rule.account != box.login:
            continue
        def match(cond):
            v = str(msg.get(cond.field,'')).casefold()
            x = cond.value.casefold()
            return {'enthält':x in v,'enthält nicht':x not in v,'gleich':x==v,'endet mit':v.endswith(x)}[cond.op]
        if (all if rule.mode=='alle' else any)(map(match,rule.conditions)):
            reasons.append(rule.name)
            if rule.action != 'Punkte':
                return rule.action=='Spam', reasons
            points += rule.points
    return points >= cfg.threshold, reasons

def status(user,item,info):
    with db() as c:
        c.execute('REPLACE INTO status VALUES(?,?,?)',(user,item,info))

def check_host(host):
    if any(not ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(host,0)):
        raise ValueError('Server')

def checked(pair):
    if pair[0] != 'OK':
        raise RuntimeError('IMAP')
    return pair[1]

def quote(folder):
    return '"' + folder.replace('\\','\\\\').replace('"','\\"') + '"'

def advance(user,folder,epoch,last):
    with db() as c:
        c.execute('REPLACE INTO cursors VALUES(?,?,?,?)',(user,folder,epoch,last))

def scan(m,user,b,cfg,report=False):
    folder = b.spam if report else 'INBOX'
    ident = json.dumps([b.host,b.login,folder])
    checked(m.select(quote(folder),readonly=report or cfg.simulation))
    epoch = str(int(m.response('UIDVALIDITY')[1][0]))
    end = int(m.response('UIDNEXT')[1][0])-1
    with db() as c:
        row = c.execute('SELECT epoch,last FROM cursors WHERE owner=? AND folder=?',(user,ident)).fetchone()
    if not row or row[0]!=epoch:
        advance(user,ident,epoch,end)
        return [], None, 'Startpunkt gesetzt'
    last = row[1]
    if end<=last:
        return [], None, 'Keine neuen Mails'
    ids = checked(m.uid('SEARCH',None,'UID',f'{last+1}:{end}'))[0].split()
    lines, hits = [], 0
    for uid in ids:
        if not last < int(uid) <= end:
            continue
        parts = checked(m.uid('FETCH',uid,'(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT TO REPLY-TO LIST-ID)])'))
        raw = next(p[1] for p in parts if isinstance(p,tuple))
        msg = message_from_bytes(raw,policy=policy.default)
        if report:
            lines.append(' • '.join(' '.join(str(msg.get(h,'–')).split())[:180] for h in ('From','Subject')))
            continue
        spam, reasons = decide(cfg,b,msg)
        if spam:
            if not cfg.simulation:
                if 'MOVE' not in m.capabilities:
                    raise RuntimeError('MOVE')
                checked(m.uid('MOVE',uid,quote(b.spam)))
            hits += 1
            status(user,'Treffer '+b.login, ('Simulation' if cfg.simulation else 'Spam')+
                   f' · UID {int(uid)} · '+', '.join(reasons))
        advance(user,ident,epoch,int(uid))
    return lines,(user,ident,epoch,end),f'{len(ids)} neu · {hits} Treffer'

def password_key(b):
    return json.dumps([b.host,b.login])

def daily(user,cfg,creds,now):
    day = now.date().isoformat()
    with db() as c:
        sent = c.execute("SELECT info FROM status WHERE owner=? AND item='Bericht'",(user,)).fetchone()
    due = bool(cfg.smtp and now.hour>=cfg.hour and (not sent or sent[0]!=day))
    chunks, commits, failures = [], [], []
    for b in cfg.boxes:
        stamp = now.strftime('%d.%m. %H:%M')+' · '
        try:
            pw = creds[password_key(b)]
            check_host(b.host)
            with imaplib.IMAP4_SSL(b.host,993,ssl_context=ssl.create_default_context(),timeout=20) as m:
                m.login(b.login,pw)
                m.capabilities = tuple(x.decode().upper() for x in checked(m.capability())[0].split())
                if cfg.smtp:
                    # Establish the spam baseline before the first live MOVE.
                    ident = json.dumps([b.host,b.login,b.spam])
                    with db() as c:
                        initialized = c.execute('SELECT 1 FROM cursors WHERE owner=? AND folder=?',(user,ident)).fetchone()
                    if due or not initialized:
                        lines, cursor, _ = scan(m,user,b,cfg,True)
                        if lines:
                            chunks.append(f'{b.login} ({len(lines)})\n'+'\n'.join(lines))
                        if cursor:
                            commits.append(cursor)
                _,_,info = scan(m,user,b,cfg)
                status(user,b.login,stamp+info)
        except Exception as exc:
            failures.append(b.login)
            status(user,b.login,stamp+'Prüfung fehlgeschlagen · '+type(exc).__name__)
    if due:
        if failures:
            chunks.append('Unvollständig. Prüfung fehlgeschlagen für '+', '.join(failures))
        mail = EmailMessage()
        mail['From'], mail['To'] = cfg.sender,cfg.recipient
        mail['Subject'] = 'MailGuard · Spamübersicht '+day
        mail.set_content('\n\n'.join(chunks) or 'Keine neuen Spam-Mails seit dem letzten Prüfstand.')
        check_host(cfg.smtp)
        with smtplib.SMTP_SSL(cfg.smtp,465,timeout=20,context=ssl.create_default_context()) as s:
            s.login(cfg.sender,creds['smtp'])
            s.send_message(mail)
        with db() as c:
            c.executemany('REPLACE INTO cursors VALUES(?,?,?,?)',commits)
            c.execute('REPLACE INTO status VALUES(?,?,?)',(user,'Bericht',day))
            c.execute("DELETE FROM status WHERE owner=? AND item='Versand'",(user,))

locks = {}
def lock(user):
    return locks.setdefault(user,threading.Lock())

def worker(stop):
    while not stop.is_set():
        with db() as c:
            names = c.execute('SELECT name FROM users').fetchall()
        for (u,) in names:
            if stop.is_set():
                return
            with lock(u):
                try:
                    with db() as c:
                        conf,blob = c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
                    daily(u,Config.model_validate_json(conf),json.loads(cipher.decrypt(blob)),datetime.now(ZoneInfo('Europe/Berlin')))
                except Exception as e:
                    status(u,'Versand','Fehler · '+type(e).__name__)
        stop.wait(600)

@asynccontextmanager
async def lifespan(app):
    stop = threading.Event()
    threading.Thread(target=worker,args=(stop,),daemon=True).start()
    yield
    stop.set()

app = FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
sessions = {}
attempts = []

def digest(pw,salt):
    return hashlib.scrypt(pw.encode(),salt=salt,n=2**15,r=8,p=1,maxmem=67108864)

@app.middleware('http')
async def guard(req: Request,call_next):
    if req.method=='POST' and (req.headers.get('x-mailguard')!='1' or
                               int(req.headers.get('content-length','0'))>500000):
        return JSONResponse({},403)
    res = await call_next(req)
    res.headers['Cache-Control']='no-store'
    res.headers['Content-Security-Policy']="default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    return res

@app.get('/')
def home():
    return FileResponse('index.html')

@app.post('/login')
def login(data:dict):
    now=time.time()
    attempts[:]=[t for t in attempts if t>now-60]
    if len(attempts)>=15:
        raise HTTPException(429)
    attempts.append(now)
    with db() as c:
        row=c.execute('SELECT salt,hash FROM users WHERE name=?',(str(data.get('name')),)).fetchone()
    if not row or not secrets.compare_digest(row[1],digest(str(data.get('password')),row[0])):
        raise HTTPException(403)
    token=secrets.token_urlsafe(32)
    sessions[token]=(data['name'],now+28800)
    res=JSONResponse({})
    res.set_cookie('mg',token,httponly=True,secure=True,samesite='strict')
    return res

def owner(req):
    u,until=sessions.get(req.cookies.get('mg'),(None,0))
    if until<time.time():
        raise HTTPException(401)
    return u

@app.post('/logout')
def logout(req:Request):
    sessions.pop(req.cookies.get('mg'),None)
    return {}

@app.get('/settings')
def settings(req:Request):
    u=owner(req)
    with db() as c:
        conf,blob=c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
        stats=dict(c.execute('SELECT item,info FROM status WHERE owner=?',(u,)))
    cfg=Config.model_validate_json(conf)
    creds=json.loads(cipher.decrypt(blob))
    return dict(name=u,config=cfg.model_dump(),status=stats,
                ready=[password_key(b) in creds for b in cfg.boxes],smtp='smtp' in creds)

def update(u,data):
    cfg=Config.model_validate(data['config'])
    with lock(u),db() as c:
        conf,blob=c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
        old=Config.model_validate_json(conf)
        prev=json.loads(cipher.decrypt(blob))
        creds={}
        if data.get('restore'):
            cfg.simulation=True
            c.execute('DELETE FROM cursors WHERE owner=?',(u,))
            c.execute('DELETE FROM status WHERE owner=?',(u,))
        else:
            for i,b in enumerate(cfg.boxes):
                k=password_key(b)
                pw=data['passwords'][i] or prev.get(k)
                if pw:
                    creds[k]=pw
            same=(old.smtp,old.sender)==(cfg.smtp,cfg.sender)
            pw=data.get('smtpPassword') or (same and prev.get('smtp'))
            if cfg.smtp and pw:
                creds['smtp']=pw
        c.execute('UPDATE users SET config=?,creds=? WHERE name=?',
                  (cfg.model_dump_json(),cipher.encrypt(json.dumps(creds).encode()),u))

@app.post('/settings')
def save(req:Request,data:dict):
    try:
        update(owner(req),data)
    except (ValueError,TypeError,KeyError,IndexError):
        raise HTTPException(400)
    return {}

if __name__=='__main__':
    if len(sys.argv)!=3 or sys.argv[1]!='adduser' or not re.fullmatch(r'[\w.-]{1,48}',sys.argv[2]):
        sys.exit('python app.py adduser NAME')
    pw=getpass.getpass('Passwort (mind. 12 Zeichen): ')
    if len(pw)<12 or pw!=getpass.getpass('Wiederholen: '):
        sys.exit('Passwort prüfen')
    salt=os.urandom(16)
    with db() as c:
        c.execute('INSERT INTO users VALUES(?,?,?,?,?)',(sys.argv[2],salt,digest(pw,salt),
                  Config().model_dump_json(),cipher.encrypt(b'{}')))
    print('Konto angelegt.')
