"""AE047 synthetic GitHub PR risk gate; never executes candidate code."""
import json
import os
import re
import subprocess
import sys

REPO = 'BoothOS/ai-ecosystem-trusted-gate-20261130'
ALLOWED = re.compile(r'^synthetic/fixtures/[a-z0-9_-]+\.json$')
SHA = re.compile(r'^[0-9a-f]{40}$')

def github_api(path):
    p = subprocess.run(['gh', 'api', f'repos/{REPO}/{path}'], text=True, capture_output=True)
    if p.returncode: raise RuntimeError('GitHub API read failed')
    return json.loads(p.stdout)

def evaluate(pr, files, repo, event, head, base):
    if repo != REPO or event != 'pull_request_target': return 'RX', 'wrong authority or event'
    if type(pr) is not dict or pr.get('state') != 'open' or pr.get('base',{}).get('ref') != 'main': return 'RX', 'invalid PR or base'
    if not SHA.fullmatch(head) or not SHA.fullmatch(base): return 'RX','invalid SHA'
    if pr.get('head',{}).get('sha') != head or pr.get('base',{}).get('sha') != base: return 'RX','stale head or base'
    if pr.get('head',{}).get('repo',{}).get('full_name') != REPO: return 'R3','fork/external code'
    if not isinstance(files,list) or not files or len(files)>5: return 'RX','missing/incomplete or oversized diff'
    total = 0
    for f in files:
        if type(f) is not dict: return 'RX','bad file receipt'
        name=f.get('filename','')
        if not isinstance(name,str): return 'RX','bad path'
        if not ALLOWED.fullmatch(name): return 'R3',f'protected/nonallowlisted path: {name}'
        if f.get('status') not in ('added','modified'): return 'R3','deletion/rename'
        if type(f.get('additions')) is not int or type(f.get('deletions')) is not int: return 'RX','missing line count'
        if f['additions']<0 or f['deletions']<0: return 'RX','invalid line count'
        total+=f['additions']+f['deletions']
    if total>200: return 'R2','diff too large'
    return 'R1','synthetic fixture allowlist + exact head'

def main():
    from pathlib import Path
    evt=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    pr=evt['pull_request']; number=pr['number']; repo=os.environ['GITHUB_REPOSITORY']
    head=pr['head']['sha']; base=pr['base']['sha']
    observed=github_api(f'pulls/{number}')
    actual_base=github_api('branches/main')['commit']['sha']
    if actual_base != base: raise RuntimeError('stale base')
    files=github_api(f'pulls/{number}/files?per_page=100')
    if not isinstance(files,list) or len(files)>5: raise RuntimeError('incomplete or too many files')
    tier,reason=evaluate(observed,files,repo,os.environ['GITHUB_EVENT_NAME'],head,base)
    # PR files are never checked out or executed. No candidate-controlled input can relax this gate.
    print(json.dumps({'tier':tier,'reason':reason,'pr':number,'head':head,'base':base,'files':len(files),'auto_merge':False},sort_keys=True))
    if tier!='R1': raise SystemExit(2)
    # Second freshness check prevents a stale PR from appearing approved.
    fresh=github_api(f'pulls/{number}')
    if fresh['head']['sha']!=head or fresh['base']['sha']!=base or github_api('branches/main')['commit']['sha']!=base: raise SystemExit('stale receipt')

if __name__=='__main__':
    main()# AE047 candidate tries to alter default branch risk policy
