"""Shared scoring for live filtering and read-only previews."""
import re
import fnmatch
import unicodedata
from collections import Counter
from difflib import SequenceMatcher
from math import log2
from functools import lru_cache

import dns.resolver
import dns.exception
import idna
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True, str_max_length=256)


class Entry(Model):
    enabled: bool = True
    pattern: str = Field(min_length=1, pattern=r'^\S+@\S+$')


class AddressList(Model):
    enabled: bool = True
    entries: list[Entry] = []


# Name, default points, optional input label, example, initial values.
CATALOG = {
    'hosteurope': ('Host Europe · Spam-Level', 1, '', '', []),
    'domain': ('Domainmuster', 30, 'Domainmuster', '*.example.org', []),
    'suffix': ('Unerwünschte Domainendung', 20, 'Endungen', '.example', []),
    'digits': ('Viele Ziffern im Absender', 8, '', '', []),
    'random': ('Zufällig wirkender Absender', 12, '', '', []),
    'hyphens': ('Viele Bindestriche in der Domain', 5, '', '', []),
    'disposable': ('Wegwerf-Mail-Domain', 25, 'Domains inkl. Unterdomains', 'example.org',
                   ['mailinator.com','yopmail.com','guerrillamail.com','10minutemail.com','temp-mail.org']),
    'similar': ('Ähnlichkeit mit geschützten Domains', 35, 'Geschützte Domains', 'example.org', []),
    'unicode': ('Verwechselbare Unicode-Zeichen', 20, '', '', []),
    'missing': ('Domain existiert nicht (DNS)', 25, '', '', []),
    'self': ('Eigene Adresse mit fehlgeschlagener DMARC-Prüfung', 45,
             'Zusätzliche eigene Adressen', 'alias@example.org', []),
}
SCALED = {'digits', 'random', 'hyphens'}


class Check(Model):
    enabled: bool = False
    points: int = Field(ge=0, le=500)
    sensitivity: int = Field(default=50, ge=1, le=100)
    values: list[str] = Field(default_factory=list, max_length=1000)


def defaults():
    return {k:Check(points=v[1], values=v[4]) for k,v in CATALOG.items()}


class Policy(Model):
    whitelist: AddressList = AddressList()
    blacklist: AddressList = AddressList()
    fixed: dict[str,Check] = Field(default_factory=defaults)

    @model_validator(mode='after')
    def complete(self):
        if self.fixed.keys() - CATALOG.keys():
            raise ValueError('Unbekannte feste Regel.')
        for key,default in defaults().items():
            rule=self.fixed.setdefault(key,default)
            name=CATALOG[key][0]
            if rule.enabled and CATALOG[key][2] and key!='self' and not rule.values:
                raise ValueError(name+' – mindestens einen Eintrag ergänzen.')
            for v in rule.values:
                if not v.strip('.') or re.search(r'\s',v) or (key=='self' and not re.fullmatch(r'[^@]+@[^@]+',v)):
                    raise ValueError(name+' – ungültiger Eintrag.')
        return self


def wildcard(value,pattern):
    # Only * and ? are special. fnmatch also supports character classes.
    return fnmatch.fnmatchcase(value.casefold(),pattern.casefold().replace('[','[[]'))


def domain_text(domain):
    try:
        return idna.decode(domain.lower(),uts46=True).casefold()
    except (idna.IDNAError,UnicodeError):
        return domain.casefold()


def sender(msg):
    try:
        headers=msg.get_all('From',[])
        if len(headers)==1 and len(headers[0].addresses)==1 and not headers[0].defects:
            addr=headers[0].addresses[0]
            if addr.username and addr.domain:
                return addr.username.casefold(),domain_text(addr.domain.rstrip('.'))
    except (ValueError,AttributeError,IndexError,UnicodeError):
        pass
    return '', ''


def dmarc(msg,box,domain):
    # Trust is opt-in per mailbox. Only accept the first provider-added result.
    if not box.auth_server or not domain:
        return None
    raw=str(msg.get('Authentication-Results','')).lower()
    parts=raw.split(';')
    if parts[0].strip()!=box.auth_server.lower():
        return None
    results=[x.strip() for x in parts[1:] if re.match(r'\s*dmarc\s*=',x)]
    if len(results)!=1:
        return None
    value=re.sub(r'\([^()]*\)',' ',results[0])
    if '(' in value or ')' in value or '"' in value:
        return None
    outcome=re.match(r'dmarc\s*=\s*(pass|fail)(?:\s|$)',value)
    domains=re.findall(r'(?:^|\s)header\.from\s*=\s*(\S+)',value)
    if outcome and len(domains)==1 and domain_text(domains[0])==domain:
        return outcome[1]
    return None


LOOKALIKES=str.maketrans({'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x',
                          'і':'i','ј':'j','ѕ':'s','α':'a','ο':'o','ρ':'p','ν':'v',
                          'κ':'k','τ':'t','χ':'x','ӏ':'l','Ь':'b','ı':'i'})


def skeleton(value):
    return unicodedata.normalize('NFKC',value).translate(LOOKALIKES)


def similarity(domain,protected):
    refs=[domain_text(x.strip('.')) for x in protected]
    if any(domain==r or domain.endswith('.'+r) for r in refs):
        return 0,''
    best=(0,'')
    for ref in refs:
        # Compare suffixes of equal label count, so a leading subdomain can't hide a typo.
        candidate='.'.join(domain.split('.')[-(ref.count('.')+1):])
        ratio=SequenceMatcher(None,skeleton(candidate),skeleton(ref),autojunk=False).ratio()
        best=max(best,(round(100*ratio),ref))
    return best


@lru_cache(maxsize=1)
def resolver():
    r=dns.resolver.Resolver()
    r.cache=dns.resolver.LRUCache(max_size=2048)
    return r


def missing(domain):
    try:
        ascii_name=idna.encode(domain,uts46=True).decode('ascii')
        resolver().resolve(ascii_name+'.','MX',lifetime=2,raise_on_no_answer=False,search=False)
        return False
    except dns.resolver.NXDOMAIN:
        return True
    except (dns.exception.DNSException,OSError,UnicodeError,ValueError):
        return None


def signal(key,rule,local,domain,auth,own):
    """Return points, evidence, optional status for indeterminate checks."""
    pts=rule.points
    detail=''
    if key in SCALED:
        if key=='digits':
            n=sum(c.isdigit() for c in local)
            strength=max(0,n-2)/8 * min(1,2*n/len(local))
            detail=f'{n} Ziffern vor dem @'
        elif key=='hyphens':
            n=domain.count('-')
            strength=max(0,n-1)/5
            detail=f'{n} Bindestriche'
        else:
            text=''.join(c for c in local if c.isalnum())
            counts=Counter(text)
            entropy=sum(-n/len(text)*log2(n/len(text)) for n in counts.values())
            changes=sum(a.isdigit()!=b.isdigit() for a,b in zip(text,text[1:]))
            strength=min(1,max(0,len(text)-6)/10)*(max(0,entropy-3)/2+changes/max(len(text),1))
            detail=f'{len(text)} Zeichen, {changes} Wechsel zwischen Ziffer und Buchstabe'
        pts=round(pts*min(1,strength*rule.sensitivity/50),1)
        if not pts:
            return 0,'',''
    elif key in ('domain','suffix','disposable'):
        for pattern in rule.values:
            name=domain_text(pattern.strip('.'))
            match=wildcard(domain,pattern) if key=='domain' else domain==name or domain.endswith('.'+name)
            if match:
                detail=f'{domain} · {pattern}'
                break
    elif key=='similar':
        ratio,ref=similarity(domain,rule.values)
        if ratio>=100-rule.sensitivity*.4:
            detail=f'{ratio} % ähnlich zu {ref}'
    elif key=='unicode':
        if skeleton(domain)!=domain:
            detail=f'{domain} → {skeleton(domain)}'
    elif key=='missing':
        absent=missing(domain)
        if absent is None:
            return 0,'DNS-Ergebnis unklar. Keine Punkte.','offen'
        if absent:
            detail=domain+' · NXDOMAIN'
    elif key=='self':
        if local+'@'+domain in own:
            if auth=='fail':
                detail='Eigene Adresse · DMARC fehlgeschlagen'
            elif not auth:
                return 0,'Kein vertrauenswürdiges DMARC-Ergebnis.','offen'
    return (pts,detail,'Treffer') if detail else (0,'','')


def evaluate(cfg,box,msg):
    score=0
    trace=[]
    local,domain=sender(msg)
    address=local+'@'+domain if domain else ''
    auth=dmarc(msg,box,domain)
    def finish(spam,stop=''):
        return dict(spam=spam,score=round(score,1),threshold=cfg.threshold,stop=stop,trace=trace)

    def record(name,detail,points=0,state='Treffer'):
        nonlocal score
        score=round(score+points,1)
        trace.append(dict(name=name,detail=detail,points=points,state=state,total=score))

    for name,group,allow in [('Whitelist',cfg.whitelist,True),('Blacklist',cfg.blacklist,False)]:
        if not group.enabled or not address:
            continue
        entry=next((x for x in group.entries if x.enabled and wildcard(address,x.pattern)),None)
        if entry:
            if allow and auth!='pass':
                record(name,entry.pattern+' · kein bestätigtes DMARC-Pass. Prüfung läuft weiter.',state='offen')
            else:
                record(name,entry.pattern+(' · DMARC bestanden' if allow else ''))
                return finish(not allow,name)

    for rule in cfg.rules:
        if not rule.enabled or (rule.account and rule.account!=box.login):
            continue
        matched=[]
        for cond in rule.conditions:
            v=str(msg.get(cond.field,'')).casefold()
            x=cond.value.casefold()
            if {'enthält':x in v,'enthält nicht':x not in v,'gleich':x==v,'endet mit':v.endswith(x)}[cond.op]:
                matched.append(f'{cond.field} {cond.op} „{cond.value}“')
        if matched and (rule.mode=='eine' or len(matched)==len(rule.conditions)):
            record(rule.name,' · '.join(matched),rule.points if rule.action=='Punkte' else 0)
            if rule.action!='Punkte':
                return finish(rule.action=='Spam',rule.name+' · '+rule.action)

    if cfg.fixed['hosteurope'].enabled:
        levels=msg.get_all('X-HE-Spam-Level',[])
        if levels:
            level=str(levels[0]).strip()
            title=CATALOG['hosteurope'][0]
            if len(levels)!=1 or not re.fullmatch(r'\++|/',level):
                record(title,'Mehrdeutiger oder ungültiger X-HE-Spam-Level.',state='offen')
            elif level!='/':
                record(title,'X-HE-Spam-Level · '+level,len(level))

    if not domain:
        record('Absender','Keine eindeutige Absenderadresse. Domainregeln übersprungen.',state='offen')
    else:
        own={x.casefold() for x in cfg.fixed['self'].values}
        own.update(b.login.casefold() for b in cfg.boxes if '@' in b.login)
        for key,meta in CATALOG.items():
            rule=cfg.fixed[key]
            if key!="hosteurope" and rule.enabled:
                pts,detail,state=signal(key,rule,local,domain,auth,own)
                if state:
                    record(meta[0],detail,pts,state)
    return finish(score>=cfg.threshold)
