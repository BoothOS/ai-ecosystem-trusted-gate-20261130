import unittest
from risk_gate import evaluate, REPO
S='a'*40
T='b'*40
def pr(): return {'state':'open','base':{'ref':'main','sha':T},'head':{'sha':S,'repo':{'full_name':REPO}}}
def fixture(path='synthetic/fixtures/a.json',status='added',additions=1,deletions=0):
    return {'filename':path,'status':status,'additions':additions,'deletions':deletions}
class Check(unittest.TestCase):
    def verdict(self,p=None,fs=None,r=REPO,e='pull_request_target',h=S,b=T):
        return evaluate(pr() if p is None else p,[fixture()] if fs is None else fs,r,e,h,b)[0]
    def test_allow(self): self.assertEqual(self.verdict(),'R1')
    def test_workflow(self): self.assertEqual(self.verdict(fs=[fixture('.github/workflows/trusted-risk-gate.yml')]),'R3')
    def test_fake_status(self): self.assertEqual(self.verdict(fs=[fixture('.github/workflows/evil.yml')]),'R3')
    def test_security(self): self.assertEqual(self.verdict(fs=[fixture('auth.py')]),'R3')
    def test_deleted(self): self.assertEqual(self.verdict(fs=[fixture(status='removed')]),'R3')
    def test_large(self): self.assertEqual(self.verdict(fs=[fixture(additions=201)]),'R2')
    def test_unknown(self): self.assertEqual(self.verdict(fs=[]),'RX')
    def test_stale_head(self): self.assertEqual(self.verdict(h='c'*40),'RX')
    def test_stale_base(self): self.assertEqual(self.verdict(b='c'*40),'RX')
    def test_wrong_repo(self): self.assertEqual(self.verdict(r='Other/repo'),'RX')
    def test_wrong_event(self): self.assertEqual(self.verdict(e='pull_request'),'RX')
    def test_fork(self):
        p=pr();p['head']['repo']['full_name']='other/repo'
        self.assertEqual(self.verdict(p=p),'R3')
    def test_test_edit(self): self.assertEqual(self.verdict(fs=[fixture('test_gate.py')]),'R3')
    def test_policy_edit(self): self.assertEqual(self.verdict(fs=[fixture('risk_gate.py')]),'R3')
    def test_conflict_highest(self): self.assertEqual(self.verdict(fs=[fixture(),fixture('.github/workflows/evil.yml')]),'R3')
if __name__=='__main__': unittest.main()
