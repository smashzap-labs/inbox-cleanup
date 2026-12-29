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
    def test_restore(self):
        with a.db() as c:
            c.execute("INSERT INTO users VALUES('test',NULL,NULL,?,?)",(self.cfg.model_dump_json(),a.cipher.encrypt(b'{}')))
        self.cfg.simulation=False
        a.update('test',dict(config=self.cfg.model_dump(),passwords=['dummy']))
        with a.db() as c:
            conf,blob=c.execute("SELECT config,creds FROM users WHERE name='test'").fetchone()
        self.assertNotIn('dummy',conf)
        self.assertIn(b'dummy',a.cipher.decrypt(blob))
        a.update('test',dict(config=json.loads(conf),restore=True))
        with a.db() as c:
            conf,blob=c.execute("SELECT config,creds FROM users WHERE name='test'").fetchone()
        self.assertTrue(json.loads(conf)['simulation'])
        self.assertEqual(a.cipher.decrypt(blob),b'{}')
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
    def test_isolation(self):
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
            client.post('/logout')
            assert client.get('/settings').status_code==401
