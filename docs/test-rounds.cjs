const fs = require('node:fs'), assert = require('node:assert/strict')
const AsyncFunction = Object.getPrototypeOf(async()=>{}).constructor
const [admission, freshness, posting] = JSON.parse(fs.readFileSync(0, 'utf8')).map(
    script=>new AsyncFunction('context','github','core','process',script))
const head='a'.repeat(40),base='b'.repeat(40),actor={id:375829058,login:'Hermes-Workshop-Bot'}
let count=0
const check=(pass,name)=>{assert.ok(pass,name);count++}
const make=()=>{
  const comments=[],outputs={},errors=[],user={id:41898282,login:'github-actions[bot]'}
  const repo={id:15}, issue={user:actor,number:8}
  const pr={state:'open',user:actor,base:{sha:base,ref:'main'},head:{repo,sha:head},changed_files:1}
  const files=[{filename:'code.py',additions:1,deletions:0,patch:'@@ -0,0 +1 @@\n+sample'}]
  const comment={user:actor,id:50,updated_at:'time',body:'Hermes discussion plan 1 '+head+'\nPlan'}
  const context={runId:800,repo:{owner:'owner',repo:'repo'},sha:base,payload:{comment,issue,repository:repo}}
  const core={setOutput:(k,v)=>outputs[k]=v,setFailed:m=>errors.push(m)}
  const run={status:'completed',event:'issue_comment',head_sha:base,head_branch:'main',actor,repository:repo,path:'.github/workflows/claude-discussion.yml'}
  const receipts=new Map()
  const github={paginate:async()=>comments,rest:{
    actions:{getWorkflowRun:async({run_id})=>({data:{...run,display_title:receipts.get(run_id)?.title}}),listJobsForWorkflowRunAttempt:async({run_id})=>({data:{jobs:[{name:receipts.get(run_id)?.job,conclusion:'success'}]}})},pulls:{get:async()=>({data:pr}),listFiles:async()=>({data:files})},
    issues:{
      listComments:()=>{},
      getComment:async({comment_id})=>({data:comment_id===comment.id?comment:comments.find(c=>c.id===comment_id)}),
      createComment:async({body})=>{const slot={body,id:1000+comments.length,user};comments.push(slot);receipts.set(context.runId,{title:'Workshop PR 8 request '+comment.id});return {data:slot}},
      updateComment:async({comment_id,body})=>{comments.find(x=>x.id===comment_id).body=body;const m=JSON.parse(outputs.marker);const f=receipts.get(context.runId);if(f)f.job='Post '+outputs.receipt+' '+body.split(' ')[8]}
    }}}
  const call=async()=>{delete outputs.packet;await admission(context,github,core,{});return !!outputs.packet}
  const env=()=>({MARKER:outputs.marker,ANSWER:JSON.stringify({position:'agree',reason:'Good @example'}),STATUS:'success'})
  const reply=(opts={})=>posting(context,github,core,{env:{...env(),...opts}})
  const fresh=()=>freshness(context,github,core,{env:env()})
  function next(phase='plan',round=1){comment.id++;context.runId++; comment.body='Hermes discussion '+phase+' '+round+' '+pr.head.sha+'\nNext'}
  return {run,pr,context,files,comment,outputs,comments,errors,call,reply,fresh,next}
}
;(async()=>{
  for(const [name,alter] of Object.entries({
    fork:x=>x.pr.head.repo={id:35},missingRepo:x=>x.pr.head.repo=null, closed:x=>x.pr.state='closed',
    wrongBase:x=>x.pr.base.sha='d'.repeat(40),nonMain:x=>x.pr.base.ref='dev',moved:x=>x.pr.head.sha='e'.repeat(40),
    unknownSender:x=>x.comment.user={id:1}, wrongAuthor:x=>x.pr.user={id:43}, codeFirst:x=>x.next('code',1),
    outOfOrder:x=>x.next('plan',2), fourthPlan:x=>x.next('plan',4),sixthCode:x=>x.next('code',6),
    empty:x=>x.comment.body='Hermes discussion plan 1 '+head+'\n  '
  })) {const f=make();alter(f);check(!await f.call()&&!f.comments.length,name)}
  for(const alteration of [x=>x.files[0].patch=undefined,x=>x.files[0].deletions=1,x=>x.pr.changed_files=3,
    x=>x.files[0].patch='+'+'a'.repeat(86000),x=>x.comment.body+='a'.repeat(4100)]){
    const f=make();alteration(f);await assert.rejects(f.call());check(!f.comments.length,'incomplete evidence')
  }
  const f=make()
  for (const [phase,max] of [['plan',3],['code',5]]) {
    for(let n=1;n<=max;n++){
      f.next(phase,n);check(await f.call(),phase+n);await f.fresh()
      check(!await f.call(),'waiting duplicate')
      await f.reply({ANSWER:JSON.stringify({position:'minor',reason:'Check @example and #123'})})
      check(f.comments.at(-1).body.includes(' minor -->')&&!f.comments.at(-1).body.includes('@example'),'valid answer')
      check(!await f.call(),'repeat'); f.next(phase,n);check(!await f.call(),'same round, new comment')
    }
    f.next(phase,max+1);check(!await f.call(),'phase limit')
  }
  f.next('plan',1);check(!await f.call(),'reopened plan')
  for(const opts of [{STATUS:'failure'}, {ANSWER:'oops'}, {ANSWER:'{}'}, {ANSWER:'{"position":"merge","reason":"go"}'},
    {ANSWER:JSON.stringify({position:'agree',reason:'a'.repeat(1401)})}]){
    const x=make();await x.call();await x.reply(opts)
    check(x.errors.length===1&&x.comments[0].body.includes(' paused -->'),'bad reply paused')
    x.next('plan',2);check(!await x.call(),'cannot skip failed round')
    x.next();check(await x.call(),'resumes same round');await x.reply();check(!x.comments[1].body.includes('paused'),'valid after pause')
  }
  for (const pre of [x=>x.pr.head.sha='f'.repeat(40),x=>x.pr.base.sha='f'.repeat(40),x=>x.pr.state='closed']){
    const x=make();await x.call();pre(x);await assert.rejects(x.fresh());await x.reply()
    check(x.errors.length===1 && !x.comments[0].body.includes('Good'),'stale')
  }
  const y=make();y.comments.push({id:2,user:{id:101},body:'<!-- workshop-v1 plan 1 10 '+head+' '+base+' 800 agree -->'})
  y.next('code',1);check(!await y.call(),'forged history')
  const stop=make();await stop.call();await stop.reply({ANSWER:JSON.stringify({position:'serious',reason:'Blocking concern'})});stop.next('code',1);check(!await stop.call(),'serious plan pause')
  stop.next('plan',2);check(!await stop.call(),'a new plan cannot clear a serious finding')
  const decision={id:1001,user:{id:123},body:'Workshop resolution 1000 '+base+' '+head+' continue',created_at:'same',updated_at:'same'}
  stop.comment.id=1200
  stop.comments.push(decision)
  check(!await stop.call(),'untrusted resolution')
  decision.user.id=286852681
  check(await stop.call(),'owner resolved for this plan');await stop.reply();stop.next('code',1);check(await stop.call(),'code after agreement')
  const agreed=make();await agreed.call();await agreed.reply();agreed.next('plan',2)
  check(!await agreed.call(),'plan already agreed')
  agreed.comments[0].body=agreed.comments[0].body.replace(' agree -->',' paused -->')
  agreed.next('plan',1);await assert.rejects(agreed.call(),/relabelled/);check(agreed.comments.length===1,'pause cannot erase an answer')
  const retry=make();await retry.call();retry.run.status='in_progress';retry.next();check(!await retry.call(),'cannot race an active run')
  retry.run.status='completed';retry.run.path='wrong.yml';await assert.rejects(retry.call());check(retry.comments[0].body.includes('waiting'),'reject wrong run')
  retry.run.path='.github/workflows/claude-discussion.yml';check(await retry.call()&&retry.comments[0].body.includes('paused'),'reclaim terminated run');await retry.reply()
  const bad=make();bad.comments.push({id:2,user:{id:41898282,login:'github-actions[bot]'},body:'<!-- workshop-v1 corrupt -->'})
  await assert.rejects(bad.call());check(bad.comments.length===1,'reject damaged history')
  for (const issue of ['forged-id','changed-outcome','wrong-sha','different-branch','other-actor','other-pr','different-event','changed-workflow']){
    const x=make(); await x.call(); await x.reply(); x.next('code',1)
    if(issue==='forged-id')x.comments[0].id+=7
    if(issue==='changed-outcome')x.comments[0].body=x.comments[0].body.replace(' agree -->',' serious -->')
    if(issue==='wrong-sha')x.comments[0].body=x.comments[0].body.replace(head,'e'.repeat(40))
    if(issue==='different-branch')x.run.head_branch='other'
    if(issue==='other-actor')x.run.actor={id:123}
    if(issue==='other-pr')x.context.payload.issue.number=42
    if(issue==='different-event')x.run.event='pull_request'
    if(issue==='changed-workflow')x.run.path='.github/workflows/different.yml'
    await assert.rejects(x.call());check(x.comments.length===1,issue)
  }
  console.log(count+' offline workflow assertions passed')
})().catch(e=>{console.error(e.message);process.exitCode=1})
