import base64
import fcntl
from pydantic import ValidationError
import os, ssl, time, sqlite3, json, imaplib, smtplib, hashlib, secrets, sys, getpass
import threading, re, ipaddress, socket
from pathlib import Path
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from zoneinfo import ZoneInfo
from email import policy, message_from_bytes
from email.message import EmailMessage
from typing import Literal
from cryptography.fernet import Fernet
from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import FileResponse, JSONResponse
from pydantic import Field, model_validator
from scoring import Policy, Model, CATALOG, SCALED, evaluate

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
    CREATE TABLE IF NOT EXISTS folder_cache(owner TEXT, account TEXT, items TEXT, PRIMARY KEY(owner,account));
    CREATE TABLE IF NOT EXISTS status(owner TEXT, item TEXT, info TEXT, PRIMARY KEY(owner,item));
    """)

class Box(Model):
    auth_server: str = Field(default="",pattern=r"^[a-zA-Z0-9.-]*$")
    host: str = Field(pattern=r'^[A-Za-z0-9.-]+$')
    login: str = Field(min_length=1, pattern=r'^[^\x00-\x1f]+$')
    spam: str = Field(min_length=1, pattern=r'^[ -~]+$')

    @model_validator(mode='after')
    def target(self):
        if self.spam.upper() == 'INBOX':
            raise ValueError('Spamordner darf nicht INBOX sein.')
        return self

class Condition(Model):
    field: Literal['From','Subject','To','Reply-To','List-Id']
    op: Literal['enthält','enthält nicht','gleich','endet mit']
    value: str = Field(min_length=1)

class Rule(Model):
    enabled: bool = True
    name: str = Field(min_length=1)
    account: str = ''
    mode: Literal['alle','eine']
    action: Literal['Spam','Erlauben','Punkte']
    points: int = Field(ge=-100, le=100)
    conditions: list[Condition] = Field(min_length=1)

class Config(Policy):
    version: Literal[1] = 1
    simulation: bool = True
    sample: int = Field(default=50,ge=1,le=500)
    boxes: list[Box] = Field(default_factory=list,max_length=20)
    rules: list[Rule] = []
    threshold: int = Field(default=50,ge=1,le=500)
    smtp: str = Field(default='',pattern=r'^[A-Za-z0-9.-]*$')
    smtp_login: str = Field(default='',pattern=r'^[^\x00-\x1f\x7f]*$')
    sender: str = ''
    recipient: str = ''
    hour: int = Field(default=7,ge=0,le=23)

    @property
    def smtp_user(self):
        return self.smtp_login or self.sender

    @model_validator(mode='after')
    def check(self):
        if len(set(b.login for b in self.boxes)) != len(self.boxes):
            raise ValueError('Postfächer – jeder Login darf nur einmal vorkommen.')
        for label,address in [('Absender',self.sender),('Empfänger',self.recipient)]:
            if self.smtp and not re.fullmatch(r'[\w.+%-]+@[\w.-]+',address):
                raise ValueError(f'Tagesbericht – gültige E-Mail-Adresse für {label} eingeben.')
        return self

HEADER_QUERY = '(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT TO REPLY-TO LIST-ID AUTHENTICATION-RESULTS X-HE-SPAM-LEVEL)])'
PROFILE = json.loads(Path(__file__).with_name('profile.json').read_text(encoding='utf-8'))

def apply_profile(cfg):
    # Work on a draft. Keep account settings, previous rules and custom domain lists.
    data=cfg.model_dump()
    data.update(simulation=True,threshold=50)
    for key,defaults in PROFILE['fixed'].items():
        rule=data['fixed'][key]
        values=rule['values']
        rule.update(defaults)
        rule['values']=list(dict.fromkeys(values+rule['values']))
    names={rule.name for rule in cfg.rules}
    data['rules'].extend(r for r in PROFILE['rules'] if r['name'] not in names)
    return validate(Config,data)


def status(user,item,info):
    with db() as c:
        c.execute('REPLACE INTO status VALUES(?,?,?)',(user,item,info))

def check_host(host):
    if any(not ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(host,0)):
        raise MailError('Nur öffentliche Mailserver werden unterstützt.')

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
        parts = checked(m.uid('FETCH',uid,HEADER_QUERY))
        raw = next(p[1] for p in parts if isinstance(p,tuple))
        msg = message_from_bytes(raw,policy=policy.default)
        if report:
            lines.append(' • '.join(' '.join(str(msg.get(h,'–')).split())[:180] for h in ('From','Subject')))
            continue
        result=evaluate(cfg,b,msg)
        if result['spam']:
            reasons=[r['name'] for r in result['trace'] if r['state']=='Treffer']
            if not cfg.simulation:
                if 'MOVE' not in m.capabilities:
                    raise MailError('Server unterstützt IMAP MOVE nicht.')
                checked(m.uid('MOVE',uid,quote(b.spam)))
            hits += 1
            status(user,'Treffer '+b.login, ('Simulation' if cfg.simulation else 'Spam')+
                   f' · UID {int(uid)} · '+', '.join(reasons))
        advance(user,ident,epoch,int(uid))
    return lines,(user,ident,epoch,end),f'{len(ids)} neu · {hits} Treffer'

def password_key(b):
    return json.dumps([b.host,b.login])

class MailError(Exception):
    pass

def explain(exc):
    if isinstance(exc, MailError):
        return str(exc)
    if isinstance(exc, socket.gaierror):
        return 'Servername nicht auflösbar. Hostname und DNS prüfen.'
    if isinstance(exc, TimeoutError):
        return 'Zeitüberschreitung. Server und Firewall prüfen.'
    if isinstance(exc, ssl.SSLCertVerificationError):
        return 'TLS-Zertifikat ungültig. Servername und Zertifikat prüfen.'
    if isinstance(exc, ssl.SSLError):
        return 'TLS-Verbindung fehlgeschlagen.'
    if isinstance(exc, ConnectionRefusedError):
        return 'Server lehnt die Verbindung ab. Port und Firewall prüfen.'
    if isinstance(exc, imaplib.IMAP4.abort):
        return 'IMAP-Verbindung abgebrochen.'
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return 'SMTP-Anmeldung abgelehnt. Login und Passwort prüfen.'
    if isinstance(exc, smtplib.SMTPException):
        return 'SMTP-Versand fehlgeschlagen. Absender und Empfänger prüfen.'
    if isinstance(exc, OSError):
        return 'Server nicht erreichbar. Netzwerk prüfen.'
    if isinstance(exc, KeyError):
        return 'Passwort fehlt. Zugang bearbeiten.'
    if isinstance(exc, (imaplib.IMAP4.error,RuntimeError)):
        return 'IMAP-Befehl fehlgeschlagen. Ordner und Berechtigungen prüfen.'
    return 'Prüfung fehlgeschlagen ('+type(exc).__name__+').'

@contextmanager
def connection(b,pw):
    if not pw:
        raise MailError('Passwort fehlt. Zugang bearbeiten.')
    check_host(b.host)
    with imaplib.IMAP4_SSL(b.host,993,ssl_context=ssl.create_default_context(),timeout=20) as m:
        try:
            m.login(b.login,pw)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error:
            raise MailError('IMAP-Anmeldung abgelehnt. Login, Passwort und IMAP-Freigabe prüfen.')
        m.capabilities=tuple(x.decode().upper() for x in checked(m.capability())[0].split())
        yield m

def folder_label(raw):
    # IMAP modified UTF-7. Keep the original value for SELECT and MOVE.
    def decode(match):
        part=match[1]
        if not part:
            return '&'
        try:
            return base64.b64decode(part.replace(',','/')+'===').decode('utf-16-be')
        except ValueError:
            return match[0]
    return re.sub(r'&([A-Za-z0-9+,]*)-',decode,raw)

def folders(m,allow_empty=False):
    result=[]
    for entry in checked(m.list()):
        if not entry:
            continue
        header=entry[0] if isinstance(entry,tuple) else entry
        match=re.fullmatch(rb'\(([^)]*)\)\s+(?:NIL|"(?:\\.|[^"])*")\s+(.+)',header,re.I)
        if not match:
            continue
        flags=match[1].lower().split()
        if b'\\noselect' in flags or b'\\nonexistent' in flags:
            continue
        raw=entry[1] if isinstance(entry,tuple) else match[2]
        if not isinstance(entry,tuple) and raw.startswith(b'"'):
            raw=re.sub(rb'\\(.)',rb'\1',raw[1:-1])
        if not re.fullmatch(rb'[ -~]{1,256}',raw) or raw.upper()==b'INBOX':
            continue
        value=raw.decode()
        result.append(dict(value=value,label=folder_label(value),junk=b'\\junk' in flags))
    if not result and not allow_empty:
        raise MailError('Kein auswählbarer Zielordner gefunden. IMAP-Freigabe prüfen.')
    return result

def probe(b,pw,verify=False,live=False):
    with connection(b,pw) as m:
        checked(m.select('INBOX',readonly=True))
        items=folders(m)
        if verify:
            if b.spam not in {x['value'] for x in items} or m.select(quote(b.spam),readonly=True)[0]!='OK':
                raise MailError('Spamordner nicht verfügbar. Ordnerliste aktualisieren.')
            if live and 'MOVE' not in m.capabilities:
                raise MailError('Server unterstützt IMAP MOVE nicht. Simulation verwenden.')
        return items

# INTERNALDATE is comparable across folders. Sequence numbers and UIDs are not.
PREVIEW_QUERY = '(INTERNALDATE '+HEADER_QUERY[1:].replace('FROM SUBJECT','MESSAGE-ID FROM SUBJECT')
MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()


def preview_parts(m, sequence):
    parts=checked(m.fetch(sequence,PREVIEW_QUERY))
    for i,part in enumerate(parts):
        if not isinstance(part,tuple):
            continue
        meta,raw=part
        match=re.search(rb'INTERNALDATE\s+"([^"]+)"',meta,re.I)
        # Some IMAP servers return INTERNALDATE after the header literal.
        if not match and i+1<len(parts) and isinstance(parts[i+1],bytes):
            match=re.search(rb'INTERNALDATE\s+"([^"]+)"',parts[i+1],re.I)
        if not match:
            raise MailError('Internes Nachrichtendatum fehlt.')
        try:
            when=parsedate_to_datetime(match[1].decode('ascii')).astimezone(timezone.utc)
        except (ValueError,TypeError,OverflowError):
            raise MailError('Internes Nachrichtendatum ungültig.')
        msg=message_from_bytes(raw,policy=policy.default)
        yield when,msg


def trim(pool,limit):
    if len(pool)>limit:
        newest=sorted(pool,key=lambda k:pool[k][0],reverse=True)[:limit]
        keep={k:pool[k] for k in newest}
        pool.clear()
        pool.update(keep)


def collect_folder(m,folder,limit,pool):
    total=int(checked(m.select(quote(folder),readonly=True))[0])
    if not total:
        return
    label=folder_label(folder)
    def take(sequence):
        for when,msg in preview_parts(m,sequence):
            mid=str(msg.get('Message-ID','')).strip()
            key=mid if mid and mid!='<>' else object()
            if key not in pool or pool[key][0]<when:
                pool[key]=(when,label,msg)
        trim(pool,limit)

    # Seed with recent sequence numbers until we have enough distinct messages.
    # An old mail moved here can have a higher sequence number than a new one.
    end=total
    while end and (end==total or len(pool)<limit):
        start=max(1,end-limit+1)
        take(f'{start}:{end}')
        end=start-1
    if not end:
        return
    cutoff=min(row[0] for row in pool.values())
    # IMAP SINCE compares calendar days without time zones. Include the day before.
    day=cutoff-timedelta(days=1)
    since=f'{day.day:02}-{MONTHS[day.month-1]}-{day.year:04}'
    candidates=(checked(m.search(None,f'1:{end}','SINCE',since))[0] or b'').split()
    ids=[n.decode('ascii') for n in candidates if n.isdigit() and 1<=int(n)<=end]
    for i in range(0,len(ids),100):
        take(','.join(ids[i:i+100]))


def simulate(m,b,cfg):
    pool={}
    warnings=[]
    names=['INBOX',b.spam]
    try:
        names.extend(item['value'] for item in folders(m,allow_empty=True))
    except imaplib.IMAP4.abort:
        raise
    except Exception as exc:
        warnings.append('Ordnerliste nicht verfügbar · '+explain(exc))
    scanned=0
    for folder in dict.fromkeys(names):
        try:
            collect_folder(m,folder,cfg.sample,pool)
            scanned+=1
        except imaplib.IMAP4.abort:
            raise
        except Exception as exc:
            warnings.append(folder_label(folder)+' · '+explain(exc))
    messages=[]
    for when,label,msg in sorted(pool.values(),key=lambda row:row[0],reverse=True)[:cfg.sample]:
        messages.append(dict(sender=str(msg.get('From','–'))[:160],subject=str(msg.get('Subject','–'))[:180],
                             folder=label,received=when.isoformat(),**evaluate(cfg,b,msg)))
    return dict(account=b.login,count=len(messages),messages=messages,folders=scanned,warnings=warnings,
                spam=sum(m['spam'] for m in messages))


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
            with connection(b,pw) as m:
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
            status(user,b.login,stamp+'Fehler · '+b.host+' · '+explain(exc))
    if due:
        if failures:
            chunks.append('Unvollständig. Prüfung fehlgeschlagen für '+', '.join(failures))
        mail = EmailMessage()
        mail['From'], mail['To'] = cfg.sender,cfg.recipient
        mail['Subject'] = 'MailGuard · Spamübersicht '+day
        mail.set_content('\n\n'.join(chunks) or 'Keine neuen Spam-Mails seit dem letzten Prüfstand.')
        check_host(cfg.smtp)
        with smtplib.SMTP_SSL(cfg.smtp,465,timeout=20,context=ssl.create_default_context()) as s:
            s.login(cfg.smtp_user,creds['smtp'])
            s.send_message(mail)
        with db() as c:
            c.executemany('REPLACE INTO cursors VALUES(?,?,?,?)',commits)
            c.execute('REPLACE INTO status VALUES(?,?,?)',(user,'Bericht',day))
            c.execute("DELETE FROM status WHERE owner=? AND item='Versand'",(user,))

locks = {}
def lock(user):
    return locks.setdefault(user,threading.Lock())

@contextmanager
def account_access(name,exclusive=False):
    # The CLI and the worker run in different processes. Readers finish before
    # deletion so no in-flight check can re-create the deleted account's data.
    key=hashlib.sha256(name.encode()).hexdigest()
    with (root/('account-'+key+'.lock')).open('a') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield


def worker(stop):
    while not stop.is_set():
        with db() as c:
            names = c.execute('SELECT name FROM users').fetchall()
        for (u,) in names:
            if stop.is_set():
                return
            with account_access(u),lock(u):
                try:
                    with db() as c:
                        row=c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
                    if not row:
                        continue
                    conf,blob=row
                    daily(u,Config.model_validate_json(conf),json.loads(cipher.decrypt(blob)),datetime.now(ZoneInfo('Europe/Berlin')))
                except Exception as e:
                    status(u,'Versand','Fehler · '+explain(e))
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
    sessions[token]=(str(data['name']),now+28800,row[0])
    res=JSONResponse({})
    # Only an explicit opt-in permits HTTP sessions on a trusted LAN.
    secure=os.getenv('SECURE_COOKIES','true').strip().lower()!='false'
    res.set_cookie('mg',token,httponly=True,secure=secure,samesite='strict')
    return res

def owner(req:Request):
    token=req.cookies.get('mg')
    session=sessions.get(token)
    if not session or session[1]<=time.time():
        sessions.pop(token,None)
        raise HTTPException(401)
    user,_,salt=session
    with account_access(user):
        # A fresh salt invalidates old sessions across CLI processes, including
        # a deleted and subsequently re-created account with the same name.
        with db() as c:
            valid=c.execute('SELECT 1 FROM users WHERE name=? AND salt=?',(user,salt)).fetchone()
        if not valid:
            sessions.pop(token,None)
            raise HTTPException(401)
        yield user


@app.post('/logout')
def logout(req:Request):
    sessions.pop(req.cookies.get('mg'),None)
    return {}

@app.get('/settings')
def settings(u:str=Depends(owner)):
    with db() as c:
        conf,blob=c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
        lists=dict(c.execute("SELECT account,items FROM folder_cache WHERE owner=?",(u,)))
        stats=dict(c.execute('SELECT item,info FROM status WHERE owner=?',(u,)))
    cfg=Config.model_validate_json(conf)
    creds=json.loads(cipher.decrypt(blob))
    return dict(name=u,config=cfg.model_dump(),status=stats,
                catalog={k:dict(name=v[0],label=v[2],example=v[3],scaled=k in SCALED)
                         for k,v in CATALOG.items()},
                folders=[json.loads(lists.get(password_key(b),"[]")) for b in cfg.boxes],
                ready=[password_key(b) in creds for b in cfg.boxes],smtp='smtp' in creds)

def validate(model,raw):
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        names={'auth_server':'Vertrauenswürdiger Prüfserver','entries':'Eintrag','pattern':'Adressmuster',
               'fixed':'Feste Regel','whitelist':'Whitelist','blacklist':'Blacklist',
               **{k:v[0] for k,v in CATALOG.items()},'boxes':'Postfach','rules':'Regel','conditions':'Bedingung','value':'Suchtext',
               'login':'Login','host':'IMAP-Server','spam':'Spamordner','name':'Name','hour':'Versandstunde',
               'sample':'Anzahl der Testmails','threshold':'Spam-Schwelle','points':'Punkte',
               'smtp':'SMTP-Server','smtp_login':'SMTP-Login','sender':'Absender','recipient':'Empfänger','account':'Postfach'}
        errors=[]
        for err in exc.errors(include_input=False)[:8]:
            path=' '.join(str(x+1) if isinstance(x,int) else names.get(x,x) for x in err['loc'])
            kind=err['type']
            msg={'missing':'Angabe fehlt','string_too_short':'Bitte ausfüllen',
                 'string_pattern_mismatch':'Format ungültig','extra_forbidden':'Unbekanntes Feld',
                 'too_short':'Mindestens ein Eintrag erforderlich','too_long':'Zu viele Einträge',
                 'int_from_float':'Ganze Zahl eingeben','string_too_long':'Eingabe zu lang'}.get(kind,'Ungültige Eingabe')
            if kind=='value_error':
                msg=str(err['ctx']['error'])
            if kind in ('greater_than_equal','less_than_equal'):
                msg=('Mindestens ' if kind.startswith('greater') else 'Höchstens ')+str(next(iter(err['ctx'].values())))
            errors.append((path or 'Konfiguration')+' – '+msg)
        raise HTTPException(422,'\n'.join(errors))

def previous(u):
    with db() as c:
        conf,blob=c.execute('SELECT config,creds FROM users WHERE name=?',(u,)).fetchone()
    return Config.model_validate_json(conf),json.loads(cipher.decrypt(blob))

def report_error(u,b,exc):
    message=f'{b.host} · {explain(exc)}'
    status(u,b.login,datetime.now(ZoneInfo('Europe/Berlin')).strftime('%d.%m. %H:%M')+' · Fehler · '+message)
    return message

@app.post('/folders')
def list_folders(data:dict,u:str=Depends(owner)):
    b=validate(Box,dict(host=data.get('host',''),login=data.get('login',''),spam='Spam'))
    pw=data.get('password') or previous(u)[1].get(password_key(b))
    try:
        items=probe(b,pw)
        if not data.get('password'):
            with db() as c:
                c.execute('REPLACE INTO folder_cache VALUES(?,?,?)',(u,password_key(b),json.dumps(items)))
        return items
    except Exception as exc:
        raise HTTPException(400,report_error(u,b,exc))

@app.post('/simulate')
def preview(data:dict,u:str=Depends(owner)):
    cfg=validate(Config,data.get('config'))
    if not cfg.simulation or not cfg.boxes:
        raise HTTPException(400,'Simulation auswählen und mindestens ein Postfach einrichten.')
    prev={} if data.get('restore') else previous(u)[1]
    result=[]
    for b,pw in zip(cfg.boxes,passwords(data,cfg)):
        try:
            with connection(b,pw or prev.get(password_key(b))) as m:
                result.append(simulate(m,b,cfg))
        except Exception as exc:
            result.append(dict(account=b.login,error=report_error(u,b,exc)))
    return result

def passwords(data,cfg):
    items=data.get('passwords',[])
    if not isinstance(items,list) or len(items)!=len(cfg.boxes) or not all(isinstance(v,str) for v in items):
        raise HTTPException(400,'Passwortfelder der Postfächer prüfen.')
    return items

@app.post('/profile')
def profile(data:dict,u:str=Depends(owner)):
    return apply_profile(validate(Config,data))


@app.post('/import')
def draft(data:dict,u:str=Depends(owner)):
    cfg=validate(Config,data)
    cfg.simulation=True
    return cfg

def update(u,data):
    cfg=validate(Config,data.get('config'))
    restore=data.get('restore')
    with lock(u):
        old,prev=previous(u)
        if restore:
            cfg.simulation=True
            prev={}
        creds={}
        fresh={}
        for i,(b,entered) in enumerate(zip(cfg.boxes,passwords(data,cfg)),1):
            k=password_key(b)
            pw=entered or prev.get(k)
            if not pw or entered or b not in old.boxes or (old.simulation and not cfg.simulation):
                try:
                    fresh[k]=probe(b,pw,verify=True,live=not cfg.simulation)
                except Exception as exc:
                    raise HTTPException(400,f'Postfach {i} ({b.login}) – '+report_error(u,b,exc))
            creds[k]=pw
        if cfg.smtp:
            same=(old.smtp,old.smtp_user)==(cfg.smtp,cfg.smtp_user)
            pw=data.get('smtpPassword') or (same and prev.get('smtp'))
            if not pw:
                if not same and prev.get('smtp'):
                    raise HTTPException(400,'Tagesbericht – Server oder SMTP-Login geändert. SMTP-Passwort erneut eingeben.')
                raise HTTPException(400,'Tagesbericht – SMTP-Passwort fehlt.')
            creds['smtp']=pw
        with db() as c:
            if restore:
                c.execute('DELETE FROM cursors WHERE owner=?',(u,))
                c.execute('DELETE FROM status WHERE owner=?',(u,))
            for (account,) in c.execute('SELECT account FROM folder_cache WHERE owner=?',(u,)).fetchall():
                if account not in creds:
                    c.execute('DELETE FROM folder_cache WHERE owner=? AND account=?',(u,account))
            for k,items in fresh.items():
                c.execute('REPLACE INTO folder_cache VALUES(?,?,?)',(u,k,json.dumps(items)))
            c.execute('UPDATE users SET config=?,creds=? WHERE name=?',
                      (cfg.model_dump_json(),cipher.encrypt(json.dumps(creds).encode()),u))

@app.post('/settings')
def save(data:dict,u:str=Depends(owner)):
    try:
        update(u,data)
    except sqlite3.Error:
        raise HTTPException(503,'Datenbank nicht beschreibbar. Speicherplatz und Volume-Berechtigungen prüfen.')
    return {}

MIN_PASSWORD_LENGTH = 8


def new_password():
    pw=getpass.getpass(f'Neues Passwort (mind. {MIN_PASSWORD_LENGTH} Zeichen): ')
    if len(pw)<MIN_PASSWORD_LENGTH:
        sys.exit(f'Das Passwort muss mindestens {MIN_PASSWORD_LENGTH} Zeichen enthalten.')
    if pw!=getpass.getpass('Wiederholen: '):
        sys.exit('Die Passwörter stimmen nicht überein.')
    salt=os.urandom(16)
    return salt,digest(pw,salt)


def add_user(name):
    salt,hashed=new_password()
    with db() as c:
        result=c.execute('INSERT INTO users VALUES(?,?,?,?,?) ON CONFLICT(name) DO NOTHING',
                         (name,salt,hashed,apply_profile(Config()).model_dump_json(),cipher.encrypt(b'{}')))
        if not result.rowcount:
            sys.exit('Dieses Konto existiert bereits. Das Passwort bleibt unverändert.')
    print('Konto angelegt.')


def account_version(name):
    # Snapshot before prompting so a concurrent change or re-creation aborts the command.
    with db() as c:
        row=c.execute('SELECT salt FROM users WHERE name=?',(name,)).fetchone()
    if not row:
        sys.exit('Konto nicht gefunden. Keine Änderung.')
    return row[0]


def change_password(name):
    old_salt=account_version(name)
    print(f'MailGuard-Passwort für {name} neu setzen.')
    salt,hashed=new_password()
    with account_access(name,exclusive=True),db() as c:
        result=c.execute('UPDATE users SET salt=?,hash=? WHERE name=? AND salt=?',
                         (salt,hashed,name,old_salt))
        if not result.rowcount:
            sys.exit('Konto wurde zwischenzeitlich geändert. Bitte erneut versuchen.')
    print('Passwort geändert. Bitte im Browser neu anmelden.')


def delete_user(name):
    old_salt=account_version(name)
    print('Das lokale Konto mit Regeln, Zugangsdaten und Prüfständen wird dauerhaft gelöscht.')
    if input('Zur Bestätigung den Benutzernamen erneut eingeben: ')!=name:
        sys.exit('Abgebrochen. Konto bleibt erhalten.')
    with account_access(name,exclusive=True),db() as c:
        result=c.execute('DELETE FROM users WHERE name=? AND salt=?',(name,old_salt))
        if not result.rowcount:
            sys.exit('Konto wurde zwischenzeitlich geändert. Bitte erneut versuchen.')
        c.execute('DELETE FROM status WHERE owner=?',(name,))
        c.execute('DELETE FROM cursors WHERE owner=?',(name,))
        c.execute('DELETE FROM folder_cache WHERE owner=?',(name,))
    print('Lokales Konto gelöscht. Postfächer beim Anbieter bleiben erhalten.')


if __name__=='__main__':
    commands={'adduser':add_user,'passwd':change_password,'deluser':delete_user}
    if len(sys.argv)!=3 or sys.argv[1] not in commands or not re.fullmatch(r'[\w.-]{1,48}',sys.argv[2]):
        sys.exit('python app.py {adduser|passwd|deluser} NAME')
    try:
        commands[sys.argv[1]](sys.argv[2])
    except (EOFError,KeyboardInterrupt):
        sys.exit('Abgebrochen.')
