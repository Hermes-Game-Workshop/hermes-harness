"""Offline follow-up acceptance. Real temporary Git objects and mocked GitHub responses."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import proof
import build
from test_maintenance import checkout_objects, commit, event

b, g = build.original, build.gate
load = lambda name: yaml.safe_load((build.ROOT/name).read_bytes())
verify, scan = load(g.WORKFLOW), load(g.SCAN)
jobs = verify["jobs"]


def node(code, data):
    p=subprocess.run(["node","-e",code],input=json.dumps(data).encode(),capture_output=True,timeout=30)
    if p.returncode:
        raise AssertionError(p.stderr.decode(errors="replace")[-1000:])
    print(p.stdout.decode().strip())


class Workflows(unittest.TestCase):
    def test_duplicate_windows_document_replay(self):
        name="docs/step-1.md"
        data=b.git(build.ROOT,"cat-file","blob",b.WINDOWS+":"+name)
        first={name:data}
        second={"docs/example.md":b"unchanged"}
        self.assertEqual(b.maintenance_sources(first,second|first),second)
        self.assertEqual(b.maintenance_sources(first,second),second)
        for old,new in (({},first),(first,{name:b"altered"}),({name:b"changed"},{name:b"changed"})):
            with self.assertRaises(ValueError):
                b.maintenance_sources(old,second|new)

    def test_triggers_permissions_and_action_pins(self):
        self.assertEqual(verify["on"]["push"],{"branches":["main"]})
        self.assertEqual(verify["on"]["pull_request"],{"branches":["main"],
                         "types":["opened","reopened","synchronize","edited","ready_for_review"]})
        self.assertEqual(set(verify["on"]),{"push","pull_request"})
        self.assertEqual(set(scan["on"]),{"workflow_call"})
        self.assertEqual(set(scan["on"]["workflow_call"]["outputs"]),set(proof.LANG))
        self.assertEqual(verify["permissions"],scan["permissions"])
        self.assertEqual(scan["permissions"],{})
        perms={"contents":"read","security-events":"write"}
        self.assertEqual(set(jobs),{"baseline","windows_policy","codeql","verify"})
        self.assertEqual(jobs["codeql"]["permissions"],perms)
        self.assertEqual(jobs["codeql"]["uses"],"./.github/workflows/codeql.yml")
        self.assertEqual(jobs["codeql"]["needs"],"baseline")
        self.assertEqual(jobs["windows_policy"]["needs"],"baseline")
        self.assertEqual(jobs["verify"]["permissions"],{"pull-requests":"read","security-events":"read"})
        self.assertEqual(jobs["verify"]["needs"],["baseline","windows_policy","codeql"])
        self.assertEqual(set(scan["jobs"]),set(proof.LANG))
        for name,job in scan["jobs"].items():
            self.assertEqual(job["permissions"],perms)
            self.assertEqual(job["runs-on"],"ubuntu-latest")
            fetch,init,analyze,receipt=job["steps"]
            self.assertEqual(fetch["uses"],"actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803")
            self.assertIs(fetch["with"]["persist-credentials"],False)
            self.assertEqual(fetch["with"]["ref"],"${{ github.sha }}")
            self.assertNotIn("path",fetch["with"])
            for step,kind in ((init,"init"),(analyze,"analyze")):
                self.assertEqual(step["uses"],"github/codeql-action/"+kind+"@536ab0cf61cdc964bbc218ac93b5274e7c297b2c")
            self.assertEqual(init["with"],{"languages":proof.LANG[name],"build-mode":"none"})
            self.assertEqual(analyze["with"],{"upload":"always","upload-database":False,
                             "wait-for-processing":True,"category":"/language:"+proof.LANG[name]})
            self.assertEqual(receipt["uses"],"actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd")
            self.assertEqual(job["outputs"]["proof"],"${{ steps.receipt.outputs.proof }}")
            self.assertEqual(scan["on"]["workflow_call"]["outputs"][name]["value"],
                             "${{ jobs."+name+".outputs.proof }}")
            self.assertNotIn("secrets",str(job))
            self.assertFalse(any("run" in step for step in job["steps"]))

    def test_event_dependencies(self):
        node(r"""
        const expr = JSON.parse(require('fs').readFileSync(0,'utf8'))
        for(const [kind,ref,result,stop,expected] of [
           ['pull_request','refs/pull/2/merge','success',false,[true,true,true,true]],
           ['pull_request','refs/pull/2/merge','failure',false,[true,false,false,true]],
           ['pull_request','refs/pull/2/merge','skipped',false,[true,false,false,true]],
           ['pull_request','refs/pull/2/merge','cancelled',true,[true,false,false,true]],
           ['push','refs/heads/main','skipped',false,[false,false,true,false]],
           ['push','refs/heads/other','skipped',false,[false,false,false,false]]]){
          const github={event_name:kind,ref},needs={baseline:{result}},cancelled=()=>stop,always=()=>true
          const actual=expr.map((code,i)=>(i!==1 || result==='success') && eval(code.slice(3,-2)))
          if(JSON.stringify(actual)!==JSON.stringify(expected))throw Error('Incorrect gating '+actual)
        }
        console.log('Six event scenarios passed')
        """,[jobs[k]["if"] for k in ("baseline","windows_policy","codeql","verify")])

    def test_actual_scan_receipts_and_final_job(self):
        node(r"""
        const [languages,scripts,final]=JSON.parse(require('fs').readFileSync(0,'utf8'))
        const head='a'.repeat(40),base='b'.repeat(40),merge='c'.repeat(40)
        const pr={number:2,state:'open',draft:false,body:'disclosure',head:{sha:head,repo:{id:3}},
                  base:{sha:base,ref:'main'},merge_commit_sha:merge}
        const context={repo:{owner:'fixture',repo:'fixture'},sha:merge,
                       payload:{repository:{id:3},pull_request:pr}}
        const env={GITHUB_REF:'refs/pull/2/merge',GITHUB_EVENT_NAME:'pull_request',GITHUB_SHA:merge,
                   GITHUB_RUN_ID:'12',GITHUB_RUN_ATTEMPT:'2'}
        const ok={result:'success'}, results={baseline:ok,windows_policy:ok,codeql:{...ok,outputs:{}}}
        const rows={},AsyncFunction=Object.getPrototypeOf(async function(){}).constructor
        let count=0
        async function receipt(key,sarif){
          let out
          const core={setOutput:(k,v)=>{if(k==='proof')out=v}}
          await new AsyncFunction('process','core',scripts[key])({env:{...env,SARIF:sarif}},core)
          return out
        }
        async function accept(x,pass){
          const {results:res,rows:data,pr:current}=x
          let countCalls=0, passed=false
          const github={request:async(route,opts)=>{
            if(route!=='GET /repos/{owner}/{repo}/code-scanning/analyses')throw Error('Wrong route')
            countCalls++
            const row=data[opts.sarif_id]
            return {data:!row?[]:x.duplicate?[row,row]:[row]}
          },rest:{pulls:{get:async()=>({data:current})}}}
          try{
            await new AsyncFunction('github','process','context','core','setTimeout',final)(
             github,{env:{...env,RESULTS:JSON.stringify(res)}},context,{info(){}},cb=>cb())
            passed=countCalls===4
          }catch(e){if(pass) throw e}
          if(passed!==pass)throw Error('Wrong acceptance in scenario '+count)
          count++
        }
        ;(async()=>{
          let i=0
          for(const [k,lang] of Object.entries(languages)){
            const id='11223344-1234-4321-abcd-00000000000'+(++i)
            results.codeql.outputs[k]=await receipt(k,id)
            rows[id]={tool:{name:'CodeQL'},category:'/language:'+lang,ref:env.GITHUB_REF,
                      id:i,sarif_id:id,error:'',rules_count:42,commit_sha:merge}
            let failed=false
            try{await receipt(k,'')}catch(e){failed=true}
            if(!failed)throw Error('Missing upload accepted')
          }
          const good={results,rows,pr}
          await accept(good,true)
          const reject=async mutate=>{const x=structuredClone(good);mutate(x);await accept(x,false)}
          for(const key of Object.keys(languages)){
            await reject(x=>delete x.results.codeql.outputs[key])
            for(const index of [0,1,2,3,4,5]) await reject(x=>{
              const proof=JSON.parse(x.results.codeql.outputs[key]);proof[index]='old'
              x.results.codeql.outputs[key]=JSON.stringify(proof)
            })
          }
          for(const key of ['baseline','windows_policy','codeql']){
            for(const result of ['skipped','failure','cancelled'])
              await reject(x=>x.results[key]={result})
            await reject(x=>delete x.results[key])
          }
          const id=Object.keys(rows)[0]
          for(const bad of [{ref:'refs/heads/main'},{commit_sha:head},{sarif_id:'other'},{id:3},
             {tool:{name:'other'}},{error:'failed'},{category:'/language:other'},{rules_count:0}])
            await reject(x=>Object.assign(x.rows[id],bad))
          await reject(x=>delete x.rows[id])
          await reject(x=>x.duplicate=true)
          for(const bad of [{draft:true},{state:'closed'},{merge_commit_sha:head},{body:'edited'}])
            await reject(x=>Object.assign(x.pr,bad))
          console.log(count+' verification cases and four invalid receipts passed')
        })().catch(e=>{console.error(e);process.exitCode=1})
        """,[proof.LANG,{k:j["steps"][-1]["with"]["script"] for k,j in scan["jobs"].items()},
             jobs["verify"]["steps"][0]["with"]["script"]])


class RealObjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix="codeql offline proof ")
        cls.addClassCleanup(tmp.cleanup)
        cls.work=Path(tmp.name).resolve()
        cls.store=cls.work/"remote.git"
        b.git(cls.work,"init","--quiet","--bare",str(cls.store))
        b.git(cls.store,"fetch","--no-tags","--quiet",str(build.ROOT),g.FOLLOWUP)
        cls.files=build.assemble()
        cls.tree=b.build_tree(cls.store,cls.files)
        cls.revision=commit(cls.store,cls.tree,g.FOLLOWUP)

    def run_case(self,success=True,changes=None,ordinary=False,bad_parent=False,bad_notice=False,windows=False):
        tree=self.tree if not changes else b.build_tree(self.store,self.files|changes)
        base=self.revision if ordinary else b.BASE
        parent=b.WINDOWS if bad_parent else self.revision if ordinary else g.FOLLOWUP
        head=commit(self.store,tree,parent)
        merged=commit(self.store,tree,base,head)
        checkout_objects(self.work/"candidate",self.store,merged)
        checkout_objects(self.work/"trusted",self.store,base)
        e=event(g.HARNESS,base,head)
        if ordinary:
            e["pull_request"]["head"]["ref"]="task/proof"
        if not bad_notice:
            e["pull_request"]["body"]=g.NOTICE
        efile=self.work/"input.json"
        efile.write_text(json.dumps(e))
        job="windows_policy" if windows else "baseline"
        step=jobs[job]["steps"][2]["run"].splitlines()
        code="\n".join(step[2:-2] if windows else step[1:-1])+"\n"
        env=dict(GITHUB_SHA=merged,GITHUB_REPOSITORY=g.HARNESS,GITHUB_EVENT_NAME="pull_request",
                 GITHUB_ACTOR_ID=str(g.OWNER),GITHUB_ACTOR="fixture",GITHUB_TRIGGERING_ACTOR="fixture",
                 GITHUB_RUN_ATTEMPT="1",GITHUB_EVENT_PATH=str(efile),RUNNER_ENVIRONMENT="offline")
        result=subprocess.run([sys.executable,"-X","utf8","-I","-S","-B","-"],input=code.encode(),
                capture_output=True,cwd=self.work,env=os.environ|env,timeout=30)
        if windows and success:
            self.assertIn(b"Hosted Windows required",result.stderr)
            self.assertNotEqual(result.returncode,0)
        else:
            self.assertEqual(success,result.returncode==0,result.stderr[-500:])
            if not success:
                self.assertNotIn(b"Hosted Windows required",result.stderr)

    def test_exact_inputs_and_ancestry(self):
        for path in (g.SCAN,g.WORKFLOW):
            self.assertEqual(self.files[path],(build.ROOT/path).read_bytes())
        self.run_case()
        self.run_case(windows=True)
        self.run_case(False,bad_parent=True)
        self.run_case(False,bad_notice=True)
        self.run_case(False,{g.SCAN:b"changed"},windows=True)
        self.run_case(False,{".github/workflows/other.yml":b"new"})
        self.run_case(False,{"test_gate.py":b"changed"})

    def test_ordinary_protection(self):
        self.run_case(changes={"docs/tasks/proof.md":b"ok"},ordinary=True)
        for path in (g.WORKFLOW,g.SCAN,"tests/More.PrOpS","tests/X.CS/packages.config","resume.py"):
            self.run_case(False,{path:b"changed"},ordinary=True)

    def test_source_filters_and_real_sparse_checkout(self):
        examples=["Directory.Build.targets","a.XpRoJ","test.sln","x.SLNX","x.slnf","x.vbproj",
                  "nuGET.Config","Packages.Config","global.json","Project.Assets.json","x.Cs/a.md",
                  "packages.LOCK.json","msbuild.rsp","ext.props","x.TARGETS","foo.csproj"]
        for name in examples:
            with self.assertRaises(ValueError):
                g.safe_sources({"tests/"+name:None})
        fixture=self.files|{"tests/sample.CS":b"// fixture", "tests/NuGet.Config":b"untrusted",
                            "tests/ignored.csproj":b"untrusted"}
        rev=commit(self.store,b.build_tree(self.store,fixture),self.revision)
        path=self.work/"sparse"
        b.git(self.work,"clone","--no-checkout","--no-local","--quiet",str(self.store),str(path))
        b.git(path,"fetch","--no-tags","--quiet",str(self.store),rev)
        params=scan["jobs"]["csharp"]["steps"][0]["with"]
        self.assertIs(params["sparse-checkout-cone-mode"],False)
        b.git(path,"sparse-checkout","set","--no-cone","--stdin",data=params["sparse-checkout"].encode())
        b.git(path,"checkout","--detach","--quiet",rev)
        found={p.relative_to(path).as_posix() for p in path.rglob("*")
               if p.is_file() and ".git" not in p.relative_to(path).parts}
        self.assertEqual(found,{"Boundary.cs","ProcessWitness.cs","tests/sample.CS"})


class Evidence(unittest.TestCase):
    def test_attempt_job_set_and_stamps(self):
        a,c,d,e,f=[v*40 for v in 'abcde']
        pr=dict(head=a,base=c,merge=d,workflow_blob=e,codeql_blob=f,state="open",number=2,author_id=g.BOT)
        expected=dict(pr,run_id=10,attempt=2,workflow_id=99,repository=g.HARNESS)
        ok=dict(status="completed",conclusion="success")
        run=dict(ok,id=10,run_number=3,run_attempt=2,workflow_id=99,event="pull_request",head_sha=a,
                 path=g.WORKFLOW,actor=dict(id=g.OWNER),triggering_actor=dict(id=g.OWNER),
                 repository=dict(full_name=g.HARNESS),head_repository=dict(full_name=g.HARNESS),
                 pull_requests=[dict(number=2,base=dict(sha=c,ref="main"),head=dict(sha=a))])
        evidence=[pr,expected,[run],[],[]]
        def job(name,steps):
            i=len(evidence[-1])+1
            evidence[-2].append(dict(ok,id=i,name=name,head_sha=a,app=dict(id=15368)))
            evidence[-1].append(dict(ok,id=i,name=name,head_sha=a,run_attempt=2,run_id=10,
                 check_run_url=f"https://api.github.com/repos/{g.HARNESS}/check-runs/{i}",
                 steps=[dict(ok,name=s) for s in steps]))
        for n in proof.PRIMARY:
            job(n,[f"Proof {c} {a} {d} 10 2"])
        for k,lang in proof.LANG.items():
            job("codeql / scan-"+k,["Checkout tested revision","Initialize "+lang,
                "Analyze "+lang,f"Scan {lang} pull_request {d} 10 2"])
        self.assertEqual(proof.verified(*evidence),(10,2))
        for mutate in (lambda x:x[-1].pop(),lambda x:x[-1].append(x[-1][0]),
              lambda x:x[-1][-1].update(run_attempt=1),lambda x:x[-1][-1].pop("run_attempt"),
              lambda x:x[0].update(codeql_blob='0'*40),lambda x:x[-1][-1].update(conclusion="skipped"),
              lambda x:x[-1][-1]["steps"].pop(),lambda x:x[-2][-1]["app"].update(id=1),
              lambda x:x[-1][-1].update(name="codeql / scan-actions"),
              lambda x:x[2][0].update(event="push"),lambda x:x[2][0]["actor"].update(id=g.BOT)):
            invalid=copy.deepcopy(evidence)
            mutate(invalid)
            with self.assertRaises((ValueError,KeyError)):
                proof.verified(*invalid)


if __name__=="__main__":
    unittest.main(verbosity=2)
