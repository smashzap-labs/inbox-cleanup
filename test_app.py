import os, tempfile, unittest, json
from unittest.mock import patch
from datetime import datetime
tmp=tempfile.TemporaryDirectory()
os.environ['DATA']=tmp.name
import app as a

class Server:
    capabilities=['MOVE']
    def __init__(self):
        self.end=4
        self.moves=[]
    def select(self,name,readonly):
        self.readonly=readonly
        return 'OK',[]
    def response(self,name):
        return name,[b'12' if name=='UIDVALIDITY' else str(self.end+1).encode()]
    def uid(self,cmd,*args):
        if cmd=='SEARCH':
            return 'OK',[b'5']
        if cmd=='FETCH':
            assert 'PEEK' in args[1]
            return 'OK',[(b'',b'From: test@example.invalid\r\nSubject: Offer\r\n\r\n')]
        assert cmd=='MOVE' and not self.readonly
        self.moves.append(args)
        return 'OK',[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def login(self,*args):pass
    def capability(self):return 'OK',[b'IMAP4rev1 MOVE']

class Tests(unittest.TestCase):
    def setUp(self):
        self.m=Server()
        self.b=a.Box(host='imap.example.invalid',login='test',spam='Junk')
        self.cfg=a.Config(boxes=[self.b],rules=[dict(name='Test',mode='alle',action='Spam',points=0,
           conditions=[dict(field='Subject',op='enthält',value='offer')])])
    def test_simulation(self):
        scan=lambda:a.scan(self.m,'one',self.b,self.cfg)
        self.assertIn('Start',scan()[2])
        self.m.end=5
        self.assertIn('1 Treffer',scan()[2])
        self.cfg.simulation=False
        scan()
        self.assertFalse(self.m.moves)
    def test_live(self):
        self.cfg.simulation=False
        a.scan(self.m,'two',self.b,self.cfg)
        self.m.end=5
        a.scan(self.m,'two',self.b,self.cfg)
        self.assertEqual(self.m.moves,[(b'5','"Junk"')])
    @patch.object(a,'probe',return_value=[dict(label='Junk',value='Junk',junk=True)])
    def test_restore(self,probe):
        with a.db() as c:
            c.execute("INSERT INTO users VALUES('test',NULL,NULL,?,?)",(self.cfg.model_dump_json(),a.cipher.encrypt(b'{}')))
        self.cfg.simulation=False
        a.update('test',dict(config=self.cfg.model_dump(),passwords=['dummy']))
        with a.db() as c:
            conf,blob=c.execute("SELECT config,creds FROM users WHERE name='test'").fetchone()
        self.assertNotIn('dummy',conf)
        self.assertIn(b'dummy',a.cipher.decrypt(blob))
        with self.assertRaises(a.HTTPException):
            a.update('test',dict(config=json.loads(conf),restore=True,passwords=[]))
        a.update('test',dict(config=json.loads(conf),restore=True,passwords=['new']))
        with a.db() as c:
            conf,blob=c.execute("SELECT config,creds FROM users WHERE name='test'").fetchone()
        self.assertTrue(json.loads(conf)['simulation'])
        self.assertEqual(json.loads(a.cipher.decrypt(blob)),{a.password_key(self.b):'new'})
    def test_report_retry(self):
        self.cfg.smtp='smtp.example.invalid'
        self.cfg.sender=self.cfg.recipient='test@example.invalid'
        with patch.object(a,'check_host'),patch.object(a.imaplib,'IMAP4_SSL',return_value=self.m),patch.object(a.smtplib,'SMTP_SSL') as smtp:
            send=smtp.return_value.__enter__.return_value.send_message
            run=lambda h:a.daily('three',self.cfg,{a.password_key(self.b):'dummy','smtp':'dummy'},datetime(2025,1,1,h))
            run(6)
            self.m.end=5
            send.side_effect=OSError()
            with self.assertRaises(OSError):run(7)
            send.side_effect=None
            run(8)
            run(9)
            self.assertEqual(send.call_count,2)
            self.assertIn('Offer',send.call_args.args[0].get_content())
            self.assertFalse(self.m.moves)
    @patch.object(a,'probe',return_value=[dict(label='Junk',value='Junk',junk=True)])
    def test_isolation(self,probe):
        from fastapi.testclient import TestClient
        client=TestClient(a.app,base_url='https://localhost',headers={'X-MailGuard':'1'})
        assert client.get('/settings').status_code==401
        for name in ['a','b']:
            with a.db() as c:
                c.execute('INSERT INTO users VALUES(?,?,?,?,?)',(name,b'salt',a.digest('dummy',b'salt'),
                          a.Config().model_dump_json(),a.cipher.encrypt(b'{}')))
            assert client.post('/login',json={'name':name,'password':'dummy'}).status_code==200
            assert client.get('/settings').json()['config']['boxes']==[]
            assert client.post('/settings',json={'config':self.cfg.model_dump(),'passwords':['dummy']}).status_code==200
            assert 'dummy' not in client.get('/settings').text
            assert client.get('/settings').json()['folders'][0][0]['value']=='Junk'
            client.post('/logout')
            assert client.get('/settings').status_code==401
    def test_history(self):
        m=PreviewServer({'INBOX':[], 'Junk':[('Offer',10,'a')], 'Trash':[('News',12,'b')],
                         'Archive':[('Copy',12,'b'),('Old',9,'c')]})
        self.assertEqual(self.cfg.sample,50)
        self.cfg.sample=2
        with patch.object(a,'advance') as advance:
            result=a.simulate(m,self.b,self.cfg)
            advance.assert_not_called()
        self.assertEqual(result['warnings'],[])
        self.assertEqual(result['folders'],4)
        self.assertEqual(result['count'],2)
        self.assertEqual([x['folder'] for x in result['messages']],['Trash','Junk'])
        self.assertEqual(result['messages'][1]['trace'][0]['name'],'Test')
        self.assertFalse(result['messages'][0]['spam'])
        self.assertEqual(result['spam'],1)

    def test_out_of_order_and_missing_ids(self):
        self.cfg.sample=2
        m=PreviewServer({'INBOX':[('Newest',28,''),('Old',1,''),('Older',2,'')],
                         'Junk':[], 'Projects/2026':[('Second',27,'')]})
        result=a.simulate(m,self.b,self.cfg)
        self.assertEqual(result['warnings'],[])
        self.assertEqual([x['subject'] for x in result['messages']],['Newest','Second'])
        self.assertEqual(m.searches,1)

    def test_preview_partial_and_empty(self):
        m=PreviewServer({'INBOX':[], 'Junk':[], 'Trash':[]})
        self.assertEqual(a.simulate(m,self.b,self.cfg)['count'],0)
        m.data['Junk']=None
        m.data['Trash']=[('Hello',23,'c')]
        result=a.simulate(m,self.b,self.cfg)
        self.assertIn('Junk',result['warnings'][0])
        self.assertEqual(result['messages'][0]['folder'],'Trash')

    def test_preview_internaldate_offset(self):
        from unittest.mock import Mock
        m=Mock()
        m.fetch.return_value=('OK',[(b'1 (BODY[] {2}',b'From: a@example.invalid'),
                                   b' INTERNALDATE " 1-Jan-2026 00:12:34 +0100")'])
        when,_=next(a.preview_parts(m,'1'))
        self.assertEqual(when.isoformat(),'2025-12-31T23:12:34+00:00')

    def test_folders(self):
        from unittest.mock import Mock
        m=Mock()
        m.list.return_value=('OK',[b'() "/" INBOX',b'(\\Noselect) "/" parent',
                b'(\\Junk) "/" "[Gmail]/Spam"',b'() NIL "B&APw-ro"',(b'() "/" {6}',b'My Box')])
        items=a.folders(m)
        self.assertEqual([x['label'] for x in items],['[Gmail]/Spam','Büro','My Box'])
        self.assertTrue(items[0]['junk'])
        self.assertEqual(items[1]['value'],'B&APw-ro')

    def test_failure_atomic(self):
        with a.db() as c:
            c.execute("INSERT INTO users VALUES('fail',NULL,NULL,?,?)",(a.Config().model_dump_json(),a.cipher.encrypt(b'{}')))
        with patch.object(a,'check_host',side_effect=a.socket.gaierror()):
            with self.assertRaises(a.HTTPException) as err:
                a.update('fail',dict(config=self.cfg.model_dump(),passwords=['dummy']))
        self.assertIn('Postfach 1',err.exception.detail)
        self.assertIn('DNS',err.exception.detail)
        self.assertEqual(a.previous('fail'),(a.Config(),{}))
        with a.db() as c:
            self.assertIn('DNS',c.execute("SELECT info FROM status WHERE owner='fail'").fetchone()[0])

    def test_diagnostics(self):
        for data,expected in [({'sample':0},'Mindestens 1'),({'sample':501},'Höchstens 500'),
                              ({'rules':[{'name':''}]},'Regel 1 Name'),({'smtp':'smtp.example.invalid'},'Absender')]:
            with self.assertRaises(a.HTTPException) as err:
                a.validate(a.Config,data)
            self.assertIn(expected,err.exception.detail)
        with patch.object(a,'check_host',side_effect=TimeoutError()):
            a.daily('offline',self.cfg,{a.password_key(self.b):'dummy'},datetime.now())
        with a.db() as c:
            info=c.execute("SELECT info FROM status WHERE owner='offline'").fetchone()[0]
        self.assertIn('Zeitüberschreitung',info)
        self.assertNotIn('dummy',info)

    def test_api_roundtrip(self):
        from fastapi.testclient import TestClient
        client=TestClient(a.app,base_url='https://localhost',headers={'X-MailGuard':'1'})
        with a.db() as c:
            c.execute('INSERT INTO users VALUES(?,?,?,?,?)',('api',b'salt',a.digest('dummy',b'salt'),
                      a.Config().model_dump_json(),a.cipher.encrypt(b'{}')))
        client.post('/login',json={'name':'api','password':'dummy'})
        self.m.list=lambda:('OK',[b'(\\Junk) "/" Junk'])
        self.m.select=lambda name,readonly:('OK',[b'0'])
        data=dict(config=self.cfg.model_dump(),passwords=['dummy'])
        with patch.object(a,'check_host'),patch.object(a.imaplib,'IMAP4_SSL',return_value=self.m):
            items=client.post('/folders',json={**self.b.model_dump(),'password':'dummy'}).json()
            self.assertEqual(items[0]['value'],'Junk')
            self.assertEqual(client.post('/settings',json=data).status_code,200)
            data['passwords']=['']
            self.assertEqual(client.post('/simulate',json=data).json()[0]['count'],0)
            data['config']['boxes'][0]['spam']='Gone'
            error=client.post('/settings',json=data)
            self.assertEqual(error.status_code,400)
            self.assertIn('Spamordner',error.json()['detail'])
            self.assertEqual(client.get('/settings').json()['config']['boxes'][0]['spam'],'Junk')

    def test_smtp_login_and_from(self):
        data=dict(smtp='smtp.example.invalid',sender='from@example.invalid',recipient='to@example.invalid')
        for user,login in [('separate','mailbox123'),('legacy','')]:
            cfg=a.Config(**data,**({'smtp_login':login} if login else {}))
            with patch.object(a,'check_host'),patch.object(a.smtplib,'SMTP_SSL') as smtp:
                a.daily(user,cfg,{'smtp':'dummy'},datetime(2025,1,1,8))
                server=smtp.return_value.__enter__.return_value
                server.login.assert_called_once_with(login or cfg.sender,'dummy')
                msg=server.send_message.call_args.args[0]
                self.assertEqual(msg['From'],cfg.sender)
                self.assertEqual(msg['To'],cfg.recipient)

    def test_smtp_password_binding(self):
        with a.db() as c:
            c.execute('INSERT INTO users VALUES(?,?,?,?,?)',('smtp',b'',b'',
                      a.Config().model_dump_json(),a.cipher.encrypt(b'{}')))
        cfg=dict(smtp='smtp.example.invalid',sender='from@example.invalid',
                 recipient='to@example.invalid',smtp_login='mailbox123')
        a.update('smtp',dict(config=cfg,smtpPassword='dummy'))
        cfg['sender']='alias@example.invalid'
        a.update('smtp',dict(config=cfg))
        self.assertEqual(a.previous('smtp')[1]['smtp'],'dummy')
        cfg['smtp_login']='mailbox456'
        with self.assertRaises(a.HTTPException) as err:
            a.update('smtp',dict(config=cfg))
        self.assertIn('erneut eingeben',err.exception.detail)
        self.assertEqual(a.previous('smtp')[0].smtp_user,'mailbox123')

class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.box=a.Box(host='imap.example.invalid',login='user',spam='Junk',auth_server='mx.example.invalid')
        self.cfg=a.Config(boxes=[self.box])

    def run_mail(self,address,auth='',subject='Hello'):
        msg=a.EmailMessage()
        msg['From']=address
        msg['Subject']=subject
        if auth:
            msg['Authentication-Results']=auth
        return a.evaluate(self.cfg,self.box,msg)

    def enable(self,key,values=()):
        check=self.cfg.fixed[key]
        check.enabled=True
        if values:
            check.values=list(values)
        return check

    def test_priority_and_auth(self):
        import scoring
        self.cfg.whitelist.entries=[scoring.Entry(pattern='u?er@*.invalid')]
        self.cfg.blacklist.entries=[scoring.Entry(pattern='*@example.invalid')]
        address='User@example.invalid'
        auth='mx.example.invalid; dmarc=pass (p=reject) header.from=example.invalid'
        self.assertEqual(self.run_mail(address,auth)['stop'],'Whitelist')
        self.assertEqual(self.run_mail(address)['stop'],'Blacklist')
        self.assertEqual(self.run_mail(address,'foreign.invalid; dmarc=pass header.from=example.invalid')['stop'],'Blacklist')
        self.assertEqual(self.run_mail(address,auth.replace('header.from=example','header.from=other'))['stop'],'Blacklist')
        self.cfg.whitelist.enabled=False
        self.assertTrue(self.run_mail(address,auth)['spam'])
        self.cfg.blacklist.entries[0].enabled=False
        self.assertFalse(self.run_mail(address)['spam'])

    def test_domain_and_suffix(self):
        self.enable('domain',['*.example.invalid'])
        self.enable('suffix',['.invalid'])
        result=self.run_mail('a@sub.example.invalid')
        self.assertTrue(result['spam'])
        self.assertEqual([x['total'] for x in result['trace']],[30,50])
        self.assertEqual(self.run_mail('a@sub.example.notinvalid')['score'],0)

    def test_disposable(self):
        self.enable('disposable',['temporary.invalid'])
        self.assertEqual(self.run_mail('a@sub.temporary.invalid')['score'],25)
        self.assertEqual(self.run_mail('a@nottemporary.invalid')['score'],0)

    def test_sensitivity(self):
        for key,address in [('digits','a129083@example.invalid'),('random','j9s3k4ns2q@example.invalid'),
                            ('hyphens','a@a-b-c-d-e.invalid')]:
            rule=self.enable(key)
            rule.sensitivity=10
            low=self.run_mail(address)['score']
            rule.sensitivity=90
            high=self.run_mail(address)['score']
            self.assertTrue(0<low<high<=rule.points)
            rule.enabled=False

    def test_similarity(self):
        self.enable('similar',['example.invalid'])
        self.assertEqual(self.run_mail('a@sub.example.invalid')['score'],0)
        self.assertEqual(self.run_mail('a@examp1e.invalid')['score'],35)
        self.enable('unicode')
        fake='exаmple.invalid'.encode('idna').decode()
        self.assertEqual(self.run_mail('a@'+fake)['score'],55)

    def test_dns(self):
        import dns.resolver
        self.enable('missing')
        with patch('scoring.resolver') as mock:
            query=mock.return_value.resolve
            query.side_effect=dns.resolver.NXDOMAIN()
            self.assertEqual(self.run_mail('a@example.invalid')['score'],25)
            query.side_effect=dns.exception.Timeout()
            self.assertEqual(self.run_mail('a@example.invalid')['score'],0)
            query.side_effect=None
            self.assertEqual(self.run_mail('a@example.invalid')['score'],0)

    def test_self(self):
        self.enable('self',['me@example.invalid'])
        auth='mx.example.invalid; dmarc=fail header.from=example.invalid'
        self.assertEqual(self.run_mail('me@example.invalid',auth)['score'],45)
        self.assertEqual(self.run_mail('other@example.invalid',auth)['score'],0)
        self.assertEqual(self.run_mail('me@example.invalid')['score'],0)

    def test_legacy_and_enabled(self):
        self.cfg=a.Config.model_validate(dict(rules=[dict(name='Allowed',mode='alle',points=0,action='Erlauben',
              conditions=[dict(field='Subject',op='enthält',value='Hello')])]))
        self.assertFalse(any(x.enabled for x in self.cfg.fixed.values()))
        self.enable('suffix',['invalid']).points=70
        self.assertFalse(self.run_mail('test@example.invalid')['spam'])
        self.cfg.rules[0].enabled=False
        self.assertTrue(self.run_mail('test@example.invalid')['spam'])
        self.assertEqual(a.Config.model_validate_json(self.cfg.model_dump_json()),self.cfg)

class ProfileTests(unittest.TestCase):
    def test_profile_merge(self):
        old=a.Config(threshold=80,simulation=False)
        old.fixed['suffix'].values=['example']
        old.fixed.pop('hosteurope')
        old=a.Config.model_validate_json(old.model_dump_json())
        self.assertFalse(old.fixed['hosteurope'].enabled)
        cfg=a.apply_profile(old)
        self.assertEqual(cfg.threshold,50)
        self.assertTrue(cfg.simulation)
        self.assertEqual(len(cfg.rules),26)
        self.assertEqual(sum(r.enabled for r in cfg.fixed.values()),11)
        self.assertTrue({'example','shop'}<=set(cfg.fixed['suffix'].values))
        cfg.rules[0].enabled=False
        self.assertEqual(a.apply_profile(cfg),cfg)
        self.assertFalse(old.simulation)
        self.assertFalse(old.rules)
        for rule in cfg.rules:
            self.assertFalse(rule.account)
            for cond in rule.conditions:
                if '@' in cond.value[1:]:
                    self.assertIn(cond.value,{
                        'follow-suggestions@mail.instagram.com','posts-recap@mail.instagram.com',
                        'posts-recaps@mail.instagram.com','stories-recap@mail.instagram.com'})
        self.assertFalse(cfg.fixed['self'].values)
        self.assertFalse(cfg.boxes)
        self.assertFalse(cfg.whitelist.entries)
        self.assertFalse(cfg.blacklist.entries)

    def test_public_defaults(self):
        cfg=a.apply_profile(a.Config())
        protected=cfg.fixed['similar']
        self.assertEqual(len(set(protected.values)),176)
        self.assertIn('outlook.com',protected.values)
        self.assertEqual((protected.points,protected.sensitivity),(40,50))
        self.assertEqual(cfg.fixed['suffix'].points,40)
        self.assertEqual(cfg.fixed['digits'].points,25)
        self.assertEqual(cfg.fixed['random'].sensitivity,60)
        self.assertEqual(cfg.fixed['unicode'].points,50)
        self.assertEqual(cfg.fixed['missing'].points,40)
        self.assertEqual(cfg.fixed['self'].points,50)
        cfg.fixed['self'].values=['alias@example.org']
        self.assertEqual(a.apply_profile(cfg).fixed['self'].values,['alias@example.org'])

    def test_host_europe(self):
        box=a.Box(host='imap.example.invalid',login='example',spam='Junk')
        cfg=a.Config(threshold=3)
        self.assertIn('X-HE-SPAM-LEVEL',a.HEADER_QUERY)
        for levels,points in [([],0),(['/'],0),(['++'],2),([' +++ '],3),(['+++++'],5),
                              (['++','+++'],0),(['3.5'],0),(['+++x'],0)]:
            mail=a.EmailMessage()
            mail['Subject']='[SPAM geq5] ++++'
            mail['X-HE-Spam-Score']='8.9'
            for level in levels:
                mail['X-HE-Spam-Level']=level
            cfg.fixed['hosteurope'].enabled=True
            result=a.evaluate(cfg,box,mail)
            self.assertEqual(result['score'],points)
            self.assertEqual(result['spam'],points>=3)
            cfg.fixed['hosteurope'].enabled=False
            self.assertEqual(a.evaluate(cfg,box,mail)['score'],0)

class PreviewServer:
    def __init__(self,data):
        self.data=data
        self.searches=0

    def list(self):
        return 'OK',[f'() "/" "{name}"'.encode() for name in self.data]

    def select(self,name,readonly):
        assert readonly
        self.rows=self.data[name.strip('"')]
        if self.rows is None:
            return 'NO',[None]
        return 'OK',[str(len(self.rows)).encode()]

    def search(self,charset,scope,term,date):
        assert term=='SINCE'
        self.searches+=1
        return 'OK',[b' '.join(str(i).encode() for i in range(1,int(scope.split(':')[1])+1))]

    def fetch(self,sequence,query):
        assert 'BODY.PEEK' in query and 'MESSAGE-ID' in query and 'INTERNALDATE' in query
        if ':' in sequence:
            start,end=map(int,sequence.split(':'))
            ids=range(start,end+1)
        else:
            ids=map(int,sequence.split(','))
        parts=[]
        for i in ids:
            subject,day,mid=self.rows[i-1]
            header=f'From: a@example.invalid\r\nSubject: {subject}\r\n'
            if mid:
                header+=f'Message-ID: <{mid}@example.invalid>\r\n'
            parts.append((f'{i} (INTERNALDATE "{day:02}-Jan-2026 12:00:00 +0000"'.encode(),header.encode()))
        return 'OK',parts

class CookieTests(unittest.TestCase):
    def test_http_opt_in(self):
        from fastapi.testclient import TestClient
        with a.db() as c:
            c.execute('INSERT INTO users VALUES(?,?,?,?,?)',('cookie',b'salt',a.digest('dummy',b'salt'),
                      a.Config().model_dump_json(),a.cipher.encrypt(b'{}')))
        for value,allowed in [(None,False),('true',False),('typo',False),('false',True)]:
            with self.subTest(value=value),patch.dict(os.environ):
                if value is None:
                    os.environ.pop('SECURE_COOKIES',None)
                else:
                    os.environ['SECURE_COOKIES']=value
                client=TestClient(a.app,base_url='http://192.0.2.1:8098',headers={'X-MailGuard':'1'})
                response=client.post('/login',json={'name':'cookie','password':'dummy'})
                self.assertEqual(response.status_code,200)
                attrs=response.headers['set-cookie'].lower().split('; ')
                self.assertEqual('secure' in attrs,not allowed)
                self.assertIn('httponly',attrs)
                self.assertIn('samesite=strict',attrs)
                self.assertEqual(client.get('/settings').status_code,200 if allowed else 401)
                if allowed:
                    client.post('/logout')
                    self.assertEqual(client.get('/settings').status_code,401)

class AccountTests(unittest.TestCase):
    def test_password_minimum_and_confirmation(self):
        for entries,error in [(['a'*7],'mindestens 8'),(['a'*8,'b'*8],'nicht überein')]:
            with patch.object(a.getpass,'getpass',side_effect=entries), self.assertRaisesRegex(SystemExit,error):
                a.add_user('short-test')
        with a.db() as c:
            self.assertIsNone(c.execute("SELECT name FROM users WHERE name='short-test'").fetchone())

    def test_eight_characters_and_duplicate(self):
        with patch.object(a.getpass,'getpass',return_value='a'*8):
            a.add_user('eight-test')
        with patch.object(a.getpass,'getpass',return_value='b'*12), self.assertRaisesRegex(SystemExit,'bereits'):
            a.add_user('eight-test')
        with a.db() as c:
            salt,stored=c.execute("SELECT salt,hash FROM users WHERE name='eight-test'").fetchone()
        self.assertEqual(stored,a.digest('a'*8,salt))

class AccountManagementTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        self.client=TestClient(a.app,base_url='https://localhost',headers={'X-MailGuard':'1'})
        self.name=self._testMethodName
        with patch.object(a.getpass,'getpass',return_value='old-test'):
            a.add_user(self.name)

    def login(self,pw):
        return self.client.post('/login',json={'name':self.name,'password':pw}).status_code

    def test_change_password(self):
        before=a.previous(self.name)
        self.assertEqual(self.login('old-test'),200)
        with patch.object(a.getpass,'getpass',side_effect=['new-test','new-test']):
            a.change_password(self.name)
        self.assertEqual(self.client.get('/settings').status_code,401)
        self.assertEqual(self.login('old-test'),403)
        self.assertEqual(self.login('new-test'),200)
        self.assertEqual(a.previous(self.name),before)

    def test_unknown_user_and_cancellation(self):
        for command in [a.change_password,a.delete_user]:
            with patch.object(a.getpass,'getpass',side_effect=AssertionError), self.assertRaisesRegex(SystemExit,'nicht gefunden'):
                command('nonexistent')
        with patch.object(a.getpass,'getpass',side_effect=AssertionError),patch('builtins.input',return_value='other'),self.assertRaisesRegex(SystemExit,'Abgebrochen'):
            a.delete_user(self.name)
        with patch.object(a.getpass,'getpass',side_effect=['short']),self.assertRaisesRegex(SystemExit,'mindestens 8'):
            a.change_password(self.name)
        self.assertEqual(self.login('old-test'),200)

    def test_delete_isolated_and_session_revoked(self):
        self.assertEqual(self.login('old-test'),200)
        other='other-user'
        with patch.object(a.getpass,'getpass',return_value='other-pw'):
            a.add_user(other)
        with a.db() as c:
            for name in (self.name,other):
                c.execute('INSERT INTO status VALUES(?,?,?)',(name,'Bericht','today'))
                c.execute('INSERT INTO folder_cache VALUES(?,?,?)',(name,'box','[]'))
                c.execute('INSERT INTO cursors VALUES(?,?,?,?)',(name,'folder','1',3))
        with patch.object(a.getpass,'getpass',side_effect=AssertionError),patch('builtins.input',return_value=self.name):
            a.delete_user(self.name)
        with a.db() as c:
            for table,column in [('users','name'),('cursors','owner'),('status','owner'),('folder_cache','owner')]:
                rows=c.execute(f'SELECT {column} FROM {table} WHERE {column} IN (?,?)',(self.name,other)).fetchall()
                self.assertEqual(rows,[(other,)])
        with patch.object(a.getpass,'getpass',return_value='old-test'):
            a.add_user(self.name)
        self.assertEqual(self.client.get('/settings').status_code,401)
