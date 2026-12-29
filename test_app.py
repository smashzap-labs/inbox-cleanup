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
        from unittest.mock import Mock
        m=Mock()
        m.select.return_value=('OK',[b'70'])
        m.fetch.return_value=('OK',[(b'',b'Subject: Offer\r\n\r\n'),b')',(b'',b'Subject: News\r\n\r\n')])
        self.assertEqual(self.cfg.sample,50)
        with patch.object(a,'advance') as advance:
            result=a.simulate(m,self.b,self.cfg)
            advance.assert_not_called()
        m.select.assert_called_once_with('INBOX',readonly=True)
        self.assertEqual(m.fetch.call_args.args[0],'21:70')
        self.assertIn('BODY.PEEK',m.fetch.call_args.args[1])
        self.assertEqual(result['count'],2)
        self.assertEqual(result['hits'][0]['rules'],['Test'])
        self.cfg.sample=2
        a.simulate(m,self.b,self.cfg)
        self.assertEqual(m.fetch.call_args.args[0],'69:70')
        m.select.return_value=('OK',[b'0'])
        self.assertEqual(a.simulate(m,self.b,self.cfg)['count'],0)
        self.assertEqual(m.fetch.call_count,2)
        m.uid.assert_not_called()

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
