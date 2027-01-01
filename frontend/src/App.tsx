import {useEffect,useMemo,useState} from"react";
import type { FormEvent, ReactNode } from "react";
import{useMutation,useQuery,useQueryClient}from"@tanstack/react-query";
import{Activity,Bot,Boxes,BrainCircuit,CheckCircle2,Cpu,FileSearch,FileText,KeyRound,LayoutDashboard,ListTodo,LockKeyhole,LogOut,RefreshCw,ShieldAlert,ShieldCheck,Workflow}from"lucide-react";
import Research from "./Research";
import ActiveTesting from "./ActiveTesting";
import NewInvestigation from "./NewInvestigation";

const configuredBase=(import.meta.env.VITE_API_BASE_URL||"").trim();
let BASE="";
let API_BASE_ERROR="";
if(configuredBase){try{const url=new URL(configuredBase);const localHost=["localhost","127.0.0.1","[::1]"].includes(url.hostname);if((url.protocol==="https:"||(url.protocol==="http:"&&localHost))&&!url.username&&!url.password&&!url.search&&!url.hash){BASE=url.origin+url.pathname.replace(/\/+$/,"")}else{API_BASE_ERROR="The API URL must use HTTPS. HTTP is allowed only for localhost."}}catch{API_BASE_ERROR="VITE_API_BASE_URL is not a valid absolute URL."}}
type AnyRow=Record<string,any>;
export async function request<T>(path:string,key:string,method="GET",body?:unknown):Promise<T>{if(API_BASE_ERROR)throw new Error(API_BASE_ERROR);const r=await fetch(BASE+path,{method,cache:"no-store",credentials:"omit",headers:{"X-Nito-Approval-Key":key,Accept:"application/json","Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})});if(!r.ok){let msg="Request failed ("+r.status+")";try{const b=await r.json();if(typeof b.detail==="string")msg=b.detail}catch{}throw new Error(msg)}return r.status===204?undefined as T:r.json()}
export async function get<T>(path:string,key:string):Promise<T>{return request<T>(path,key)}
const date=(v?:string|null)=>v?new Date(v).toLocaleString():"—";
const title=(s:string)=>s.replaceAll("_"," ").replace(/\b\w/g,c=>c.toUpperCase());
function Pill({value}:{value:string}){return <span className={"pill "+value.toLowerCase().replaceAll("_","-")}><i/>{title(value)}</span>}
function Panel({name,sub,children}:{name:string;sub?:string;children:ReactNode}){return <section className="panel"><div className="panel-head"><div><h2>{name}</h2>{sub&&<p>{sub}</p>}</div></div>{children}</section>}
function Empty({text}:{text:string}){return <div className="empty">{text}</div>}
function Table({headers,rows}:{headers:string[];rows:ReactNode[][]}){return rows.length?<div className="table-scroll"><table><thead><tr>{headers.map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((row,i)=><tr key={i}>{row.map((cell,j)=><td key={j}>{cell}</td>)}</tr>)}</tbody></table></div>:<Empty text="No records found."/>}
function Metric({label,value,detail,icon:Icon}:{label:string;value:string|number;detail:string;icon:any}){return <div className="metric"><span className="metric-icon"><Icon size={19}/></span><div><small>{label}</small><strong>{value}</strong><em>{detail}</em></div></div>}
export default function App(){
 const queryClient=useQueryClient();
 const[key,setKey]=useState("");const[draft,setDraft]=useState("");const[page,setPage]=useState("Overview");const[search,setSearch]=useState("");const[sessionExpired,setSessionExpired]=useState(false);
 useEffect(()=>{if(!key)return;const inactivityLimit=15*60*1000;let deadline=Date.now()+inactivityLimit;let timeout:ReturnType<typeof setTimeout>;let locked=false;const lock=()=>{if(locked)return;locked=true;clearTimeout(timeout);queryClient.clear();setKey("");setDraft("");setSessionExpired(true)};const arm=()=>{clearTimeout(timeout);timeout=setTimeout(()=>{if(Date.now()>=deadline)lock();else arm()},Math.max(0,deadline-Date.now()))};const activity=()=>{if(Date.now()>=deadline){lock();return}deadline=Date.now()+inactivityLimit;arm()};window.addEventListener("pointerdown",activity,{passive:true});window.addEventListener("keydown",activity);window.addEventListener("touchstart",activity,{passive:true});window.addEventListener("wheel",activity,{passive:true});const visibility=()=>{if(document.visibilityState==="visible"&&Date.now()>=deadline)lock()};document.addEventListener("visibilitychange",visibility);arm();return()=>{clearTimeout(timeout);window.removeEventListener("pointerdown",activity);window.removeEventListener("keydown",activity);window.removeEventListener("touchstart",activity);window.removeEventListener("wheel",activity);document.removeEventListener("visibilitychange",visibility)}},[key,queryClient]);
 if(!key)return <main className="auth"><form className="auth-card" onSubmit={e=>{e.preventDefault();if(draft.trim()){setSessionExpired(false);setKey(draft.trim())}}}><div className="logo"><ShieldCheck size={27}/></div><small className="eyebrow">NITO AI / OPERATOR CONSOLE</small><h1>Secure access</h1><p>Enter the operator key for your local NITO backend. It remains in this tab's memory and is never saved to browser storage.</p>{API_BASE_ERROR&&<div className="notice">{API_BASE_ERROR} No credentials will be sent.</div>}{sessionExpired&&<div className="safe-note">Session locked after 15 minutes of inactivity. Re-enter your operator key.</div>}<label htmlFor="operator-key">Operator key</label><small className="subline">API target: {BASE||"same-origin local proxy"}</small><div className="key-field"><KeyRound size={17}/><input id="operator-key" type="password" disabled={!!API_BASE_ERROR} autoComplete="off" placeholder="Paste operator key" value={draft} onChange={e=>setDraft(e.target.value)}/></div><button className="primary" disabled={!draft.trim()||!!API_BASE_ERROR}>Connect to NITO</button><div className="safe-note"><LockKeyhole size={15}/> Authenticated operator console · Controlled actions</div></form></main>;
 const nav=[["New Investigation",FileSearch],["Overview",LayoutDashboard],["Agents",Bot],["Tasks",Boxes],["Reports",FileText],["Plans",Workflow],["Execution Runs",Activity],["AI Providers",BrainCircuit],["Research",ListTodo],["Active Testing",ShieldAlert]];
 return <div className="shell"><aside className="sidebar"><div className="brand"><div className="logo"><ShieldCheck size={22}/></div><div><b>NITO<span> AI</span></b><small>SECURITY PLATFORM</small></div></div><small className="nav-label">WORKSPACE</small><nav>{nav.map(([name,Icon]:any)=><button key={name} className={page===name?"nav active":"nav"} onClick={()=>{setPage(name);setSearch("")}}><Icon size={18}/>{name}</button>)}</nav><div className="side-bottom"><div className="read-card"><LockKeyhole size={16}/><div><b>Operator mode</b><small>Scoped task controls</small></div></div><button className="disconnect" onClick={()=>{queryClient.clear();setKey("");setDraft("");setSessionExpired(false)}}><LogOut size={14}/> Disconnect key</button></div></aside><main className="main"><header><span>NITO AI <b>/</b> Security operations</span><div className="header-actions"><button className="refresh-all" type="button" onClick={()=>queryClient.invalidateQueries()} aria-label="Refresh dashboard data"><RefreshCw size={14}/> Refresh data</button><BackendMeta/></div></header><div className="content">
 {page==="New Investigation"&&<NewInvestigation keyValue={key}/>}
 {page==="Overview"&&<Overview keyValue={key}/>}
 {page==="Agents"&&<Agents keyValue={key} search={search} setSearch={setSearch}/>}
 {page==="Tasks"&&<Tasks keyValue={key} search={search} setSearch={setSearch}/>}{page==="Reports"&&<Reports keyValue={key} search={search} setSearch={setSearch}/>}
 {page==="Plans"&&<Plans keyValue={key}/>}{page==="Execution Runs"&&<Runs keyValue={key}/>}
 {page==="AI Providers"&&<Providers keyValue={key}/>}
 {page==="Research"&&<Research keyValue={key}/>}
 {page==="Active Testing"&&<ActiveTesting keyValue={key}/>}
 </div></main></div>
}
function BackendMeta(){const q=useQuery({queryKey:["backend-meta"],queryFn:async()=>{if(API_BASE_ERROR)throw new Error(API_BASE_ERROR);const [root,health]=await Promise.all([fetch(BASE+"/openapi.json",{cache:"no-store",credentials:"omit"}),fetch(BASE+"/health",{cache:"no-store",credentials:"omit"})]);if(!root.ok||!health.ok)throw new Error("Backend health check failed");const ready=await fetch(BASE+"/ready",{cache:"no-store",credentials:"omit"}).then(response=>response.ok).catch(()=>false);return {schema:await root.json(),ready};},retry:0,refetchInterval:30000,refetchOnWindowFocus:true});const state=q.isLoading?"checking":q.isError||!q.data?.ready?"offline":"online";const label=state==="checking"?"CHECKING API":q.isError?"API UNAVAILABLE":state==="online"?"API READY":"API NOT READY";return <span className={"local "+state} role="status" aria-live="polite"><i/>{label}<small>{q.data?.schema?.info?.version?"v"+q.data.schema.info.version:"—"}</small></span>}
function Heading({eyebrow,name,desc}:{eyebrow:string;name:string;desc:string}){return <div className="heading"><small className="eyebrow">{eyebrow}</small><h1>{name}</h1><p>{desc}</p></div>}
function useData<T>(id:string,path:string,key:string){return useQuery({queryKey:[id],queryFn:()=>get<T>(path,key)})}
function Problem({error,retry}:{error:unknown;retry:()=>void}){return <div className="problem" role="alert">{error instanceof Error?error.message:"Unable to load data"} <button type="button" onClick={retry} aria-label="Retry request"><RefreshCw size={15}/></button></div>}
function Overview({keyValue}:{keyValue:string}){
 const s=useData<AnyRow>("summary","/dashboard/summary",keyValue),a=useData<AnyRow[]>("activity","/dashboard/recent-activity?limit=10",keyValue),p=useData<AnyRow[]>("performance","/dashboard/agent-performance?limit=8",keyValue);
 if(s.isLoading)return <><Heading eyebrow="COMMAND CENTER" name="Overview" desc="Live operational status across the NITO security platform."/><div className="empty">Loading operational data…</div></>;
 if(s.isError||!s.data)return <><Heading eyebrow="COMMAND CENTER" name="Overview" desc="Live operational status across the NITO security platform."/><Problem error={s.error} retry={()=>s.refetch()}/></>;
 const d=s.data,e=d.execution_engine||{},total=d.tasks?.total??Object.values(d.tasks||{}).reduce((x:any,y:any)=>x+y,0);
 return <><Heading eyebrow="COMMAND CENTER" name="Overview" desc="Live operational status across the NITO security platform."/><div className="metrics"><Metric label="Registered agents" value={d.agents?.total??0} detail={(d.agents?.running??0)+" running"} icon={Bot}/><Metric label="Total tasks" value={total} detail={(d.tasks?.completed??0)+" completed"} icon={ListTodo}/><Metric label="Executions" value={d.executions?.total??Object.values(d.executions||{}).reduce((x:any,y:any)=>x+y,0)} detail={(d.executions?.failed??0)+" failed"} icon={Activity}/><Metric label="Execution engine" value={e.is_running?"Online":"Offline"} detail={e.worker_count+"/"+e.max_workers+" workers"} icon={Cpu}/></div><div className="columns"><Panel name="Task distribution" sub="Current task states"><div className="bars">{["pending","queued","running","completed","failed","cancelled"].map(k=>{const n=d.tasks?.[k]||0;return <div className="bar-row" key={k}><span>{title(k)}</span><b>{n}</b><div><i className={"bar "+k} style={{width:(total?100*n/total:0)+"%"}}/></div></div>})}</div></Panel><Panel name="System health" sub="Backend runtime indicators"><div className="health"><p><span>Dashboard API</span><Pill value="reachable"/></p><p><span>Execution engine</span><Pill value={e.is_running?"running":"offline"}/></p><p><span>Queue depth</span><b>{e.queue_size??0}</b></p><p><span>Worker capacity</span><b>{e.worker_count??0} / {e.max_workers??0}</b></p><p><span>Approved plans</span><b>{d.plans?.approved??0}</b></p></div><div className="notice"><ShieldCheck size={16}/> Operational controls are limited to authenticated task actions; plans remain approval-gated.</div></Panel></div><div className="columns"><Panel name="Recent activity" sub="Latest task and orchestration events">{a.isLoading?<Empty text="Loading activity…"/>:a.isError?<Problem error={a.error} retry={()=>a.refetch()}/>:<Table headers={["Activity","Type","Status","Created"]} rows={(a.data||[]).map(x=>[x.label,x.activity_type,<Pill value={x.status}/>,date(x.created_at)])}/>}</Panel><Panel name="Agent performance" sub="Aggregate execution outcomes">{p.isLoading?<Empty text="Loading metrics…"/>:p.isError?<Problem error={p.error} retry={()=>p.refetch()}/>:<Table headers={["Agent","Executions","Success"]} rows={(p.data||[]).map(x=>[x.name,x.total_executions,Math.round(x.success_rate*100)+"%"])}/>}</Panel></div><p className="timestamp">Last refreshed: {date(d.generated_at)}</p></>
}
function Agents({keyValue,search,setSearch}:{keyValue:string;search:string;setSearch:(s:string)=>void}){
 const client=useQueryClient();
 const q=useData<AnyRow>("agents","/api/agents/?limit=100",keyValue),items=q.data?.agents??[];
 const update=useMutation({mutationFn:({id,status}:{id:string;status:"idle"|"disabled"})=>request<AnyRow>("/api/agents/"+encodeURIComponent(id)+"/status",keyValue,"PATCH",{status}),onSuccess:()=>{client.invalidateQueries({queryKey:["agents"]});client.invalidateQueries({queryKey:["summary"]})}});
 const rows=useMemo(()=>items.filter((x:AnyRow)=>(x.name+" "+x.id+" "+(x.capabilities||[]).join(" ")).toLowerCase().includes(search.toLowerCase())),[items,search]);
 return <><Heading eyebrow="FLEET MANAGEMENT" name="Agents" desc="Review registered agents and control whether idle agents may accept new tasks."/><Panel name="Agent registry" sub={(q.data?.total??items.length)+" registered agents · showing "+items.length}><SearchBox value={search} change={setSearch}/>{q.isLoading?<Empty text="Loading agents…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:<Table headers={["Agent","Capabilities","Status","Registered","Actions"]} rows={rows.map((x:AnyRow)=>[<><b>{x.name}</b><small className="subline">{x.id}</small></>,(x.capabilities||[]).join(", ")||"—",<Pill value={x.status}/>,date(x.created_at),<div className="task-actions">{x.status!=="running"&&<button type="button" disabled={update.isPending} onClick={()=>{const next=x.status==="disabled"?"idle":"disabled";if(window.confirm(next==="disabled"?"Disable "+x.name+"? Queued tasks assigned to this agent will fail closed when dequeued; active work is not interrupted.":"Enable "+x.name+"?"))update.mutate({id:x.id,status:next})}}>{x.status==="disabled"?"Enable":"Disable"}</button>}</div>])}/>}
 {update.isError&&<Problem error={update.error} retry={()=>update.reset()}/>}
 <div className="notice"><ShieldCheck size={15}/> Running status is controlled by the execution engine. Disabling an agent does not interrupt work already running. Queued tasks assigned to a disabled agent fail closed when dequeued.</div>
 </Panel></>
}
const TASK_INPUT_EXAMPLES:Record<string,{label:string;example:Record<string,unknown>;help:string}>={
"nito-asset-inventory-001":{label:"Asset Inventory",example:{target:"replace-with-server-allowlisted-domain"},help:"Required: target. DNS plus optional read-only Shodan index enrichment for subdomains, indexed services, technologies and cloud hints. No active scanning."},
"nito-shodan-recon-001":{label:"Shodan Recon",example:{target:"replace-with-server-allowlisted-domain"},help:"Required: target. Read-only search of Shodan indexed data. Configure NITO_SHODAN_API_KEY on the backend; no active scanning."},
"nito-configuration-audit-001":{label:"Configuration Audit",example:{target:"your-configuration-name",settings:{debug_mode:false,default_credentials_enabled:false,mfa_required:true,audit_logging_enabled:true,public_admin_interface:false,encryption_at_rest:true,password_min_length:14,session_timeout_minutes:15,tls_min_version:"1.3"}},help:"Required: target and settings object. Supply a configuration snapshot; this agent performs no network inspection."},
"nito-report-generation-001":{label:"Report Generation",example:{target:"your-authorized-domain",findings:[]},help:"Required: target and findings array. Use [] when there are no findings to summarize."},
"nito-web-application-audit-001":{label:"Web Application Audit",example:{target:"replace-with-server-allowlisted-domain"},help:"Required: target. Read-only HTTPS response review; target and redirects must remain in server-configured scope."},
"nito-web-security-headers-001":{label:"Web Security Headers",example:{target:"replace-with-server-allowlisted-domain"},help:"Required: target. Read-only HTTPS header check; backend enforces its exact server-configured domain allowlist."}
};
function validateAgentInput(agentId:string,raw:unknown):void{
if(!raw||typeof raw!=="object"||Array.isArray(raw))throw new Error("Task input must be a JSON object.");
const root=raw as AnyRow;
const parameters=root.parameters&&typeof root.parameters==="object"&&!Array.isArray(root.parameters)?root.parameters:root;
if(!Object.keys(parameters).length)throw new Error("Task input is empty. Select an agent and provide its required fields.");
const known=["nito-asset-inventory-001","nito-shodan-recon-001","nito-web-application-audit-001","nito-web-security-headers-001","nito-report-generation-001","nito-configuration-audit-001"];
if(known.includes(agentId)&&(typeof parameters.target!=="string"||!parameters.target.trim()))throw new Error((TASK_INPUT_EXAMPLES[agentId]?.label||"Selected agent")+" requires a non-empty target.");
if(agentId==="nito-configuration-audit-001"&&(!parameters.settings||typeof parameters.settings!=="object"||Array.isArray(parameters.settings)||Object.keys(parameters.settings).length===0))throw new Error("Configuration Audit requires a settings object with at least one setting.");
if(agentId==="nito-report-generation-001"&&!Array.isArray(parameters.findings))throw new Error("Report Generation requires a findings array (use [] when there are no findings).");
};
function Tasks({keyValue,search,setSearch}:{keyValue:string;search:string;setSearch:(s:string)=>void}){
 const client=useQueryClient();
 const[status,setStatus]=useState("all"),[titleValue,setTitleValue]=useState(""),[description,setDescription]=useState(""),[agentId,setAgentId]=useState(""),[inputJson,setInputJson]=useState(""),[authorized,setAuthorized]=useState(false),[formError,setFormError]=useState(""),[selectedTaskId,setSelectedTaskId]=useState<string|null>(null);
 const q=useData<AnyRow[]>("tasks","/dashboard/tasks?limit=100",keyValue);
 const detail=useQuery({queryKey:["task-detail",selectedTaskId],queryFn:()=>get<AnyRow>("/tasks/"+encodeURIComponent(selectedTaskId!),keyValue),enabled:Boolean(selectedTaskId),retry:0});
 const agents=useData<AnyRow>("task-create-agents","/api/agents/?limit=100",keyValue);
 const refresh=()=>{client.invalidateQueries({queryKey:["tasks"]});client.invalidateQueries({queryKey:["summary"]});client.invalidateQueries({queryKey:["activity"]})};
 const create=useMutation({mutationFn:()=>{let parsed:unknown;try{parsed=JSON.parse(inputJson)}catch{throw new Error("Input must be valid JSON.")}validateAgentInput(agentId,parsed);return request<AnyRow>("/tasks/",keyValue,"POST",{title:titleValue.trim(),description:description.trim(),agent_id:agentId||null,input:parsed})},onSuccess:()=>{setTitleValue("");setDescription("");setInputJson("");setFormError("");refresh()}});
 const act=useMutation({mutationFn:({id,action}:{id:string;action:"queue"|"cancel"|"retry"})=>request<AnyRow>("/tasks/"+encodeURIComponent(id)+"/"+action,keyValue,"POST"),onSuccess:refresh});
 const items=q.data||[];
 const rows=items.filter((x:AnyRow)=>(status==="all"||x.status===status)&&(x.title+" "+x.id+" "+(x.agent_id||"")).toLowerCase().includes(search.toLowerCase()));
 const createTask=(e:FormEvent)=>{e.preventDefault();setFormError("");if(!authorized){setFormError("Confirm that the target is within the server-configured authorized scope.");return}create.mutate()};
 return <><Heading eyebrow="WORK QUEUE" name="Tasks" desc="Create pending work, then explicitly queue or cancel tasks. Agent-side scope checks remain authoritative."/>
 <Panel name="Create task" sub="New tasks are created as pending. Queueing starts execution and requires a separate confirmation.">
 <form onSubmit={createTask} className="task-form">
 <label>Task title<input required minLength={3} maxLength={150} value={titleValue} onChange={e=>setTitleValue(e.target.value)} placeholder="e.g. Review security headers"/></label>
 <label>Description<input maxLength={2000} value={description} onChange={e=>setDescription(e.target.value)} placeholder="Purpose and authorized assessment context"/></label>
 <label>Agent<select required value={agentId} onChange={e=>{const next=e.target.value;setAgentId(next);setInputJson(next&&TASK_INPUT_EXAMPLES[next]?JSON.stringify(TASK_INPUT_EXAMPLES[next].example,null,2):"")}}><option value="">Select a registered agent</option>{(agents.data?.agents||[]).filter((a:AnyRow)=>a.status!=="disabled").map((a:AnyRow)=><option key={a.id} value={a.id}>{a.name} · {a.id}</option>)}</select></label>
 <label>Task input (JSON)<textarea required rows={8} placeholder={agentId&&TASK_INPUT_EXAMPLES[agentId]?JSON.stringify(TASK_INPUT_EXAMPLES[agentId].example,null,2):"Select an agent to load its required input template."} value={inputJson} onChange={e=>setInputJson(e.target.value)} spellCheck={false}/>{agentId&&TASK_INPUT_EXAMPLES[agentId]&&<small className="subline">{TASK_INPUT_EXAMPLES[agentId].help}</small>}</label>
 <label className="scope-confirm"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)}/> I confirm this task is limited to systems I own or am explicitly authorized to assess, and its target is within the server-configured scope.</label>
 {formError&&<div className="problem" role="alert">{formError}</div>}{create.isError&&<Problem error={create.error} retry={()=>create.mutate()}/>}
 <button className="primary task-submit" disabled={create.isPending||!titleValue.trim()||!agentId||!authorized}>{create.isPending?"Creating…":"Create pending task"}</button>
 </form></Panel>
 <Panel name="Task registry" sub={(q.data?.length??0)+" tasks loaded"}>
 <div className="toolbar"><SearchBox value={search} change={setSearch}/><select aria-label="Filter tasks by status" value={status} onChange={e=>setStatus(e.target.value)}><option value="all">All statuses</option>{["pending","queued","running","completed","failed","cancelled"].map(x=><option key={x}>{x}</option>)}</select></div>
 {q.isLoading?<Empty text="Loading tasks…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:<Table headers={["Task","Agent","Status","Created","Actions"]} rows={rows.map((x:AnyRow)=>[<><b>{x.title}</b><small className="subline">{x.id}</small></>,x.agent_id||"Unassigned",<Pill value={x.status}/>,date(x.created_at),<div className="task-actions"><button type="button" onClick={()=>setSelectedTaskId(x.id)}>Details</button>{["failed","cancelled"].includes(x.status)&&!x.orchestration_managed&&<button type="button" disabled={act.isPending} onClick={()=>{if(window.confirm("Create a new pending task from this "+x.status+" task?"))act.mutate({id:x.id,action:"retry"})}}>Retry</button>}{x.orchestration_managed&&["failed","cancelled"].includes(x.status)&&<small>Retry through a new plan run</small>}{x.status==="pending"&&<button type="button" disabled={act.isPending} onClick={()=>{if(window.confirm("Queue this task for execution? The selected agent will enforce its server-configured scope."))act.mutate({id:x.id,action:"queue"})}}>Queue</button>}{["pending","queued"].includes(x.status)&&<button type="button" disabled={act.isPending} onClick={()=>{if(window.confirm("Cancel this task?"))act.mutate({id:x.id,action:"cancel"})}}>Cancel</button>}</div>])}/>}
 {act.isError&&<Problem error={act.error} retry={()=>act.reset()}/>}
 </Panel>
 {selectedTaskId&&<Panel name="Task details and result" sub={"Authenticated full task record · "+selectedTaskId}>
 <div className="task-actions"><button type="button" onClick={()=>{setSelectedTaskId(null)}}>Close details</button><button type="button" onClick={()=>detail.refetch()} disabled={detail.isFetching}>{detail.isFetching?"Refreshing…":"Refresh result"}</button></div>
 {detail.isLoading?<Empty text="Loading task result…"/>:detail.isError?<Problem error={detail.error} retry={()=>detail.refetch()}/>:detail.data?<><div className="health"><p><span>Task</span><b>{detail.data.title}</b></p><p><span>Agent</span><b>{detail.data.agent_id||"Unassigned"}</b></p><p><span>Status</span><Pill value={detail.data.status}/></p><p><span>Created</span><b>{date(detail.data.created_at)}</b></p><p><span>Started</span><b>{date(detail.data.started_at)}</b></p><p><span>Completed</span><b>{date(detail.data.completed_at)}</b></p></div>
 {detail.data.error&&<div className="problem" role="alert"><b>Execution error</b><p>{detail.data.error}</p></div>}
 <h3>Execution result</h3>{typeof detail.data.result?.output?.report_markdown==="string"&&<><h3>Passive asset inventory report</h3><pre className="json report">{detail.data.result.output.report_markdown}</pre></>}{detail.data.result?<><h3>Raw execution result</h3><pre className="json">{JSON.stringify(detail.data.result,null,2)}</pre></>:<Empty text={detail.data.status==="completed"?"Task completed but no result payload was saved.":"No result payload is available yet."}/>}
 </>:<Empty text="Task details are unavailable."/>}
 </Panel>}
 </>
}
function SearchBox({value,change}:{value:string;change:(s:string)=>void}){return <div className="search"><input aria-label="Search records" value={value} onChange={e=>change(e.target.value)} placeholder="Search records…"/></div>}
function Reports({keyValue,search,setSearch}:{keyValue:string;search:string;setSearch:(s:string)=>void}){
 const[severity,setSeverity]=useState("all");
 const q=useData<AnyRow[]>("reports","/dashboard/reports?limit=50",keyValue);
 const reports=q.data||[];
 const rows=reports.filter((x:AnyRow)=>{
  const matches=(x.title+" "+x.target+" "+x.summary+" "+x.task_id).toLowerCase().includes(search.toLowerCase());
  const counts=x.severity_counts||{};
  return matches&&(severity==="all"||(counts[severity]||0)>0);
 });
 return <><Heading eyebrow="INTELLIGENCE" name="Security Reports" desc="Completed security assessment reports with bounded, redacted evidence and severity summaries."/>
 <Panel name="Report library" sub={(q.data?.length??0)+" completed reports loaded"}>
 <div className="toolbar"><SearchBox value={search} change={setSearch}/><select aria-label="Filter reports by severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="all">All severities</option>{["critical","high","medium","low","info"].map(x=><option key={x} value={x}>{title(x)}</option>)}</select></div>
 {q.isLoading?<Empty text="Loading reports…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:rows.length?<div className="report-list">{rows.map((x:AnyRow)=><article className="report-card" key={x.task_id}><div className="report-head"><div><b>{x.title}</b><small>{x.target} · {date(x.created_at)}</small><small className="subline">Task {x.task_id}</small></div><Pill value={x.ai_synthesis_status||"unknown"}/></div><p>{x.summary}</p><div className="severity-counts">{["critical","high","medium","low","info"].map(k=><span key={k} className={"severity "+k}><b>{x.severity_counts?.[k]||0}</b> {title(k)}</span>)}</div><details><summary>Read full report</summary><pre className="report-body">{x.report_markdown}</pre></details>{x.truncated&&<div className="notice">The report was shortened to fit the dashboard response limit.</div>}</article>)}</div>:<Empty text="No completed security reports match this filter."/>}
 </Panel></>;
}
function Plans({keyValue}:{keyValue:string}){
 const client=useQueryClient();
 const q=useData<AnyRow[]>("plans","/dashboard/plans?limit=100",keyValue),runsQuery=useData<AnyRow[]>("recent-runs","/dashboard/runs?limit=100",keyValue);
 const[goal,setGoal]=useState("Review the security posture of an authorized web application");
 const[scope,setScope]=useState("");
 const[proposal,setProposal]=useState<AnyRow|null>(null);
 const[proposalJson,setProposalJson]=useState("");
 const[authorization,setAuthorization]=useState(false);
 const[approvalNote,setApprovalNote]=useState("I reviewed the proposed steps and confirm the target is within my authorized scope.");
 const[stored,setStored]=useState<AnyRow|null>(null);
 const[session,setSession]=useState<AnyRow|null>(null);
 const[run,setRun]=useState<AnyRow|null>(null);
 const[tasks,setTasks]=useState<AnyRow[]>([]);
 const[busy,setBusy]=useState("");
 const[error,setError]=useState("");
 const[notice,setNotice]=useState("");
 const[planJson,setPlanJson]=useState('{"goal":"Review a supplied configuration snapshot","authorized_scope":"Static configuration data supplied by the operator; no network access","steps":[{"id":"config_review","title":"Review supplied configuration snapshot","action":"configuration_audit","input":{"target":"local-config-snapshot","settings":{"debug_mode":false,"mfa_required":true,"audit_logging_enabled":true}}}]}');

 const[authorizationConfirmed,setAuthorizationConfirmed]=useState(false);
 const[validated,setValidated]=useState<AnyRow|null>(null);
 const[approvalPlanId,setApprovalPlanId]=useState("");
 const[approvalConfirmed,setApprovalConfirmed]=useState(false);
 const[workflow,setWorkflow]=useState<Record<string,AnyRow>>({});
 const refresh=()=>{client.invalidateQueries({queryKey:["plans"]});client.invalidateQueries({queryKey:["summary"]});client.invalidateQueries({queryKey:["recent-runs"]});client.invalidateQueries({queryKey:["tasks"]});client.invalidateQueries({queryKey:["activity"]})};
 const perform=async(label:string,fn:()=>Promise<void>)=>{setBusy(label);setError("");setNotice("");try{await fn()}catch(e){setError(e instanceof Error?e.message:"Request failed")}finally{setBusy("")}};
 const propose=()=>perform("Generating proposal…",async()=>{const result=await request<AnyRow>("/ai/plans/propose",keyValue,"POST",{goal:goal.trim(),authorized_scope:scope.trim(),allow_cloud:false});setProposal(result);setProposalJson(JSON.stringify(result,null,2));setAuthorization(false);setStored(null);setSession(null);setRun(null);setTasks([]);setNotice("Proposal generated. Review every step and edit the JSON before saving.");});
 const persist=()=>perform("Saving plan…",async()=>{let parsed:AnyRow;try{parsed=JSON.parse(proposalJson)}catch{throw new Error("Plan JSON is invalid.")}if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))throw new Error("Plan must be a JSON object.");if(!authorization)throw new Error("Explicitly confirm authorization after reviewing the plan.");parsed.authorization_confirmed=true;const result=await request<AnyRow>("/orchestrator/plans",keyValue,"POST",parsed);setStored(result);setProposal(result.plan);setProposalJson(JSON.stringify(result.plan,null,2));setNotice("Plan saved as pending approval. It has not been executed.");q.refetch();});
 const approve=()=>perform("Recording approval…",async()=>{if(!stored?.plan?.plan_id)throw new Error("Save a plan first.");const result=await request<AnyRow>("/orchestrator/plans/"+encodeURIComponent(stored.plan.plan_id)+"/approve",keyValue,"POST",{authorization_confirmed:true,approval_note:approvalNote.trim()});setStored(result);setNotice("Human approval recorded. No task has been queued yet.");q.refetch();});
 const prepare=()=>perform("Preparing session…",async()=>{const id=stored?.plan?.plan_id;if(!id)throw new Error("Approved plan is unavailable.");const result=await request<AnyRow>("/orchestrator/plans/"+encodeURIComponent(id)+"/sessions",keyValue,"POST");setSession(result);setNotice("Session prepared. Execution has not started.");});
 const createRun=()=>perform("Creating run…",async()=>{if(!session?.session_id)throw new Error("Prepare a session first.");const result=await request<AnyRow>("/orchestrator/sessions/"+encodeURIComponent(session.session_id)+"/runs",keyValue,"POST");setRun(result);setNotice("Run created. Tasks are not materialized or queued yet.");});
 const materialize=()=>perform("Materializing tasks…",async()=>{if(!run?.run_id)throw new Error("Create a run first.");const result=await request<AnyRow[]>("/orchestrator/runs/"+encodeURIComponent(run.run_id)+"/materialize",keyValue,"POST");setTasks(result);const refreshed=await request<AnyRow>("/orchestrator/runs/"+encodeURIComponent(run.run_id),keyValue);setRun(refreshed);setNotice(result.length+" pending task records created. No agent has been dispatched yet.");});
 const advance=()=>perform("Advancing one step…",async()=>{if(!run?.run_id)throw new Error("Create a run first.");const result=await request<AnyRow>("/orchestrator/runs/"+encodeURIComponent(run.run_id)+"/advance",keyValue,"POST");setRun(result.run);setNotice("Coordinator action: "+result.action+(result.active_step_id?" · "+result.active_step_id:"")+". Press Advance again only after reviewing the current run state.");});
 const refreshRun=()=>perform("Refreshing run…",async()=>{if(!run?.run_id)throw new Error("Create a run first.");const result=await request<AnyRow>("/orchestrator/runs/"+encodeURIComponent(run.run_id),keyValue);setRun(result);});
 const resumePlan=(id:string)=>perform("Restoring saved workflow…",async()=>{
  const saved=await request<AnyRow>("/orchestrator/plans/"+encodeURIComponent(id),keyValue);
  setStored(saved);setProposal(saved.plan);setProposalJson(JSON.stringify(saved.plan,null,2));
  setAuthorization(Boolean(saved.plan?.authorization_confirmed));setSession(null);setRun(null);setTasks([]);
  if(saved.status==="approved"){
   const sessions=await request<AnyRow[]>("/orchestrator/plans/"+encodeURIComponent(id)+"/sessions?limit=20",keyValue);
   const latestSession=sessions[0];
   if(latestSession){
    setSession(latestSession);
    const runs=await request<AnyRow[]>("/orchestrator/sessions/"+encodeURIComponent(latestSession.session_id)+"/runs?limit=20",keyValue);
    const latestRun=runs[0];
    if(latestRun){
     setRun(latestRun);
     setTasks((latestRun.steps||[]).filter((step:AnyRow)=>step.task_id).map((step:AnyRow)=>({id:step.task_id})));
    }
   }
  }
  setNotice("Saved workflow restored from backend state. Review its current status before taking another action.");
 });
 const validate=useMutation({mutationFn:async()=>{if(!authorizationConfirmed)throw new Error("Confirm the authorized scope before validating this plan.");let parsed:unknown;try{parsed=JSON.parse(planJson)}catch{throw new Error("Plan must be valid JSON.")}if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))throw new Error("Plan must be a JSON object.");const payload={...(parsed as AnyRow),authorization_confirmed:true};const result=await request<AnyRow>("/orchestrator/plans/validate",keyValue,"POST",payload);return {payload,result}},onSuccess:(value)=>setValidated(value)});
 const createManual=useMutation({mutationFn:()=>{if(!validated)throw new Error("Validate the current plan before saving.");return request<AnyRow>("/orchestrator/plans",keyValue,"POST",validated.payload)},onSuccess:(result)=>{setValidated(null);setAuthorizationConfirmed(false);setStored(result);setProposal(result.plan);setProposalJson(JSON.stringify(result.plan,null,2));setNotice("Plan validated and saved as pending approval. It has not been executed.");refresh();}});
 const approveInline=useMutation({mutationFn:({id,note}:{id:string;note:string})=>request<AnyRow>("/orchestrator/plans/"+encodeURIComponent(id)+"/approve",keyValue,"POST",{authorization_confirmed:true,approval_note:note}),onSuccess:()=>{setApprovalPlanId("");setApprovalNote("");setApprovalConfirmed(false);setNotice("Human approval recorded for the selected plan.");refresh();}});
 const operate=useMutation({mutationFn:async({action,planId,id}:{action:"prepare"|"create_run"|"materialize"|"advance";planId:string;id:string})=>{
  if(action==="prepare")return {action,planId,data:await request<AnyRow>("/orchestrator/plans/"+encodeURIComponent(id)+"/sessions",keyValue,"POST")};
  if(action==="create_run")return {action,planId,data:await request<AnyRow>("/orchestrator/sessions/"+encodeURIComponent(id)+"/runs",keyValue,"POST")};
  if(action==="materialize")return {action,planId,data:await request<AnyRow[]>("/orchestrator/runs/"+encodeURIComponent(id)+"/materialize",keyValue,"POST")};
  return {action,planId,data:await request<AnyRow>("/orchestrator/runs/"+encodeURIComponent(id)+"/advance",keyValue,"POST")};
 },onSuccess:(result)=>{setWorkflow(prev=>{const current=prev[result.planId]||{};if(result.action==="prepare")return {...prev,[result.planId]:{...current,session:result.data}};if(result.action==="create_run")return {...prev,[result.planId]:{...current,run:result.data,materialized:false}};if(result.action==="materialize")return {...prev,[result.planId]:{...current,materialized:true,materializedCount:result.data.length}};return {...prev,[result.planId]:{...current,run:result.data.run,lastProgress:result.data}}});refresh()}});
 const startOperation=(action:"prepare"|"create_run"|"materialize"|"advance",planId:string,id:string)=>{const messages={prepare:"Prepare this approved plan? This checks dependencies but does not execute tasks.",create_run:"Create a run record? No task will execute yet.",materialize:"Create pending task records for every plan step? They will not be queued.",advance:"Advance this run by one step? This may dispatch one approved task. Built-in network agents enforce the server-configured exact domain allowlist. Continue only if that allowlist is correct."};if(window.confirm(messages[action]))operate.mutate({action,planId,id})};
 const changed=(value:string)=>{setPlanJson(value);setValidated(null);validate.reset();createManual.reset();};
 const planId=stored?.plan?.plan_id;
 const allTasksMaterialized=Boolean(run?.steps?.length)&&Boolean(run?.steps?.every((step:AnyRow)=>Boolean(step.task_id)));
 return <><Heading eyebrow="ORCHESTRATION" name="Plans" desc="Author or generate a defensive plan, review and validate it, explicitly approve it, then control each execution step."/>
 <Panel name="AI plan proposal" sub="Cloud AI is disabled for this request. A model proposal is never authorization and never starts execution.">
 <form className="task-form" onSubmit={e=>{e.preventDefault();propose()}}>
 <label>Goal<input required minLength={3} maxLength={300} value={goal} onChange={e=>setGoal(e.target.value)}/></label>
 <label>Authorized scope<input required minLength={3} maxLength={500} value={scope} onChange={e=>setScope(e.target.value)} placeholder="Exact domain or assets you are authorized to assess"/></label>
 <button className="primary" disabled={!!busy||!scope.trim()}>{busy==="Generating proposal…"?"Generating…":"Generate AI proposal"}</button>
 </form>
 {proposal&&<><h3>Review and edit proposed plan</h3><p className="subline">Check every target, action, dependency and input. The AI cannot confirm authorization. The checkbox below is your explicit confirmation for the approval workflow.</p>
 <label className="scope-confirm"><input type="checkbox" checked={authorization} onChange={e=>setAuthorization(e.target.checked)}/> I have reviewed this plan and confirm every target is within systems I own or am explicitly authorized to assess.</label>
 <label>Plan JSON<textarea rows={14} spellCheck={false} value={proposalJson} onChange={e=>setProposalJson(e.target.value)}/></label>
 <button type="button" className="primary" disabled={!!busy||!authorization||!!stored} onClick={persist}>Save reviewed plan</button></>}
 </Panel>
 <Panel name="Create execution plan" sub="Plans are validated before persistence and remain non-executable until separately prepared and run through guarded orchestration APIs.">

 <form className="plan-form" onSubmit={e=>{e.preventDefault();validate.mutate()}}>
 <label>Plan definition (JSON)<textarea rows={13} spellCheck={false} value={planJson} onChange={e=>changed(e.target.value)}/></label>
 <label className="scope-confirm"><input type="checkbox" checked={authorizationConfirmed} onChange={e=>{setAuthorizationConfirmed(e.target.checked);setValidated(null)}}/> I confirm that the declared scope is limited to systems and data I own or am explicitly authorized to assess.</label>
 {validate.isError&&<Problem error={validate.error} retry={()=>validate.mutate()}/>}
 <button className="primary" disabled={validate.isPending||!authorizationConfirmed}>{validate.isPending?"Validating…":"Validate plan"}</button>
 </form>
 {validated&&<div className="validation-result"><div className="notice"><ShieldCheck size={15}/> Valid plan · {validated.result.step_count} step(s) · execution order: {(validated.result.execution_order||[]).join(" → ")}</div><button className="primary" type="button" disabled={createManual.isPending} onClick={()=>createManual.mutate()}>{createManual.isPending?"Saving…":"Save pending-approval plan"}</button></div>}
 {createManual.isError&&<Problem error={createManual.error} retry={()=>createManual.mutate()}/>}
 </Panel>

 {stored&&<Panel name="Human approval and controlled execution" sub="Each action is separate. Nothing advances automatically.">
 <div className="health"><p><span>Plan ID</span><b>{planId}</b></p><p><span>Approval state</span><Pill value={stored.status}/></p><p><span>Session</span><b>{session?.session_id||"Not prepared"}</b></p><p><span>Run</span><b>{run?.run_id||"Not created"}</b></p></div>
 {stored.status!=="approved"?<><label>Approval note<input minLength={10} maxLength={500} value={approvalNote} onChange={e=>setApprovalNote(e.target.value)}/></label><button className="primary" type="button" disabled={!!busy||approvalNote.trim().length<10} onClick={approve}>Confirm human approval</button></>:<><div className="notice"><ShieldCheck size={15}/> Approved by an authenticated operator. Approval alone does not execute tasks.</div>
 {!session&&<button type="button" disabled={!!busy} onClick={prepare}>Prepare execution session</button>}
 {session&&!run&&<button type="button" disabled={!!busy} onClick={createRun}>Create orchestration run</button>}
 {run&&<><div className="plan"><div className="plan-top"><b>Run status</b><Pill value={run.status}/></div><Table headers={["Step","Status","Task"]} rows={(run.steps||[]).map((s:AnyRow)=>[s.step_id,<Pill value={s.status}/>,s.task_id||"—"])}/></div>
 {!allTasksMaterialized&&<button type="button" disabled={!!busy} onClick={materialize}>Materialize pending tasks</button>}
 {allTasksMaterialized&&<div className="notice">{tasks.length||run.steps.length} tasks materialized. Each Advance request dispatches or reconciles at most one orchestration step.</div>}
 <div className="task-actions"><button type="button" disabled={!!busy} onClick={refreshRun}>Refresh run state</button><button type="button" className="primary" disabled={!!busy||!allTasksMaterialized||["completed","failed"].includes(run.status)} onClick={advance}>Advance one step</button></div>
 </>}</>}
 </Panel>}
 {busy&&<div className="empty" role="status">{busy}</div>}{error&&<div className="problem" role="alert">{error}</div>}{notice&&<div className="notice" role="status">{notice}</div>}
 <Panel name="Saved plans" sub={(q.data?.length??0)+" plans loaded"}>
 {q.isLoading?<Empty text="Loading plans…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:q.data?.length?<div className="plan-list">{q.data.map((x:AnyRow)=>{const state=workflow[x.plan_id]||{};const session=state.session||(x.latest_session_id?{session_id:x.latest_session_id,ready_step_ids:[]}:null);const run=state.run||(session?(runsQuery.data||[]).find((item:AnyRow)=>item.session_id===session.session_id):null);const materialized=state.materialized??Boolean(run?.steps?.length&&run.steps.every((step:AnyRow)=>step.task_id));const materializedCount=state.materializedCount??(run?.steps||[]).filter((step:AnyRow)=>step.task_id).length;return <article className="plan" key={x.plan_id}><div className="plan-top"><div><b>{x.goal}</b><small>{x.plan_id} · {date(x.created_at)}</small></div><Pill value={x.status}/></div><p><small>AUTHORIZED SCOPE</small><br/>{x.authorized_scope}</p><p><small>STEPS</small> · {x.steps?.length??0} defined</p><ol>{(x.steps||[]).map((step:AnyRow)=><li key={step.id}><b>{step.title}</b><small>{step.action}</small></li>)}</ol><div className="notice"><ShieldCheck size={15}/> {x.requires_human_approval?"Human approval required; approval will not start execution.":"Approval recorded; execution remains separately controlled."}</div>
 <div className="task-actions"><button type="button" disabled={!!busy} onClick={()=>resumePlan(x.plan_id)}>Resume workflow</button></div>
 {x.status==="pending_approval"&&<div className="plan-approval"><button type="button" onClick={()=>{setApprovalPlanId(approvalPlanId===x.plan_id?"":x.plan_id);setApprovalNote("");setApprovalConfirmed(false)}}>{approvalPlanId===x.plan_id?"Close approval":"Review and approve"}</button>{approvalPlanId===x.plan_id&&<form onSubmit={e=>{e.preventDefault();if(approvalConfirmed&&approvalNote.trim().length>=10)approveInline.mutate({id:x.plan_id,note:approvalNote.trim()})}}><label>Approval note<textarea rows={3} minLength={10} maxLength={500} required value={approvalNote} onChange={e=>setApprovalNote(e.target.value)} placeholder="Record why this scope and plan are authorized."/></label><label className="scope-confirm"><input type="checkbox" checked={approvalConfirmed} onChange={e=>setApprovalConfirmed(e.target.checked)}/> I reviewed the plan goal, scope and steps, and confirm authorization.</label><button className="primary" disabled={!approvalConfirmed||approvalNote.trim().length<10||approveInline.isPending}>{approveInline.isPending?"Recording approval…":"Record human approval"}</button></form>}</div>}
 {x.status==="approved"&&<div className="plan-ops">
 {!session?<button type="button" disabled={operate.isPending} onClick={()=>startOperation("prepare",x.plan_id,x.plan_id)}>Prepare session</button>:<><div className="notice">Session prepared · {session.session_id} · {state.session?.ready_step_ids?.length??"—"} ready step(s)</div>
 {!run?<button type="button" disabled={operate.isPending||runsQuery.isLoading||runsQuery.isError} onClick={()=>startOperation("create_run",x.plan_id,session.session_id)}>Create run</button>:<><div className="run-summary"><b>Run {run.status}</b><small>{run.run_id}</small><small>{run.steps?.length??0} step(s)</small></div>
 {run.steps?.map((step:AnyRow)=><div className="run-step" key={step.step_id}><span>{step.step_id}</span><Pill value={step.status}/></div>)}
 {!materialized?<button type="button" disabled={operate.isPending||run.status!=="ready"} onClick={()=>startOperation("materialize",x.plan_id,run.run_id)}>Materialize pending tasks</button>:<><div className="notice">{materializedCount} pending task(s) materialized. No task is queued automatically.</div>{["ready","running"].includes(run.status)&&<button type="button" disabled={operate.isPending} onClick={()=>startOperation("advance",x.plan_id,run.run_id)}>Advance one step / check progress</button>}</>}
 {state.lastProgress&&<div className="notice">Last operation: {state.lastProgress.action}{state.lastProgress.active_step_id?" · "+state.lastProgress.active_step_id:""}{state.lastProgress.task_id?" · "+state.lastProgress.task_id:""}</div>}
 </>}
 </>}
 </div>}
 </article>})}</div>:<Empty text="No saved plans found."/>}
 {approveInline.isError&&<Problem error={approveInline.error} retry={()=>approveInline.reset()}/>}
 {runsQuery.isError&&<Problem error={runsQuery.error} retry={()=>runsQuery.refetch()}/>}
 {operate.isError&&<Problem error={operate.error} retry={()=>operate.reset()}/>}
 </Panel>
 <div className="notice"><LockKeyhole size={15}/> Plan approval is an audit record only. Nothing executes until you explicitly prepare a session, create a run, materialize tasks and advance a step. Every advance requires explicit confirmation. Built-in network agents enforce the exact domains configured in NITO_SECURITY_ALLOWED_DOMAINS; the browser confirmation is not a security boundary.</div>

 </>;
}

function Runs({keyValue}:{keyValue:string}){
 const client=useQueryClient();
 const q=useData<AnyRow[]>("recent-runs","/dashboard/runs?limit=10",keyValue);
 const refresh=()=>{client.invalidateQueries({queryKey:["recent-runs"]});client.invalidateQueries({queryKey:["plans"]});client.invalidateQueries({queryKey:["tasks"]});client.invalidateQueries({queryKey:["summary"]});client.invalidateQueries({queryKey:["activity"]})};
 const materialize=useMutation({mutationFn:(runId:string)=>request<AnyRow[]>("/orchestrator/runs/"+encodeURIComponent(runId)+"/materialize",keyValue,"POST"),onSuccess:refresh});
 const advance=useMutation({mutationFn:(runId:string)=>request<AnyRow>("/orchestrator/runs/"+encodeURIComponent(runId)+"/advance",keyValue,"POST"),onSuccess:refresh});
 return <><Heading eyebrow="EXECUTION TRACE" name="Execution runs" desc="Inspect dependency progress, materialize approved work, and advance one step at a time."/><Panel name="Recent orchestration runs" sub="Sanitized run progress from the authenticated dashboard API">{q.isLoading?<Empty text="Loading run history…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:q.data?.length?<div className="plan-list">{q.data.map((run:AnyRow)=>{const steps=run.steps||[];const materialized=steps.length>0&&steps.every((step:AnyRow)=>Boolean(step.task_id));return <article className="plan" key={run.run_id}><div className="plan-top"><div><b>{run.run_id}</b><small>Session {run.session_id} · {date(run.created_at)}</small></div><Pill value={run.status}/></div><p>{steps.length} steps · {(run.ready_step_ids||[]).length} ready</p><Table headers={["Step","Position","Status","Task"]} rows={steps.map((step:AnyRow)=>[step.step_id,step.position,<Pill value={step.status}/>,step.task_id||"—"])}/><div className="plan-ops">{!materialized&&run.status==="ready"&&<button type="button" disabled={materialize.isPending} onClick={()=>{if(window.confirm("Materialize pending task records for every step in this approved run? No task will be queued."))materialize.mutate(run.run_id)}}>Materialize pending tasks</button>}{materialized&&["ready","running"].includes(run.status)&&<button type="button" disabled={advance.isPending} onClick={()=>{if(window.confirm("Advance this run by one step? This may dispatch one approved task. Server-side agent scope checks remain authoritative."))advance.mutate(run.run_id)}}>Advance one step / check progress</button>}</div></article>})}</div>:<Empty text="No recent orchestration runs found."/>}
 {materialize.isError&&<Problem error={materialize.error} retry={()=>materialize.reset()}/>}
 {advance.isError&&<Problem error={advance.error} retry={()=>advance.reset()}/>}
 </Panel></>;
}
function Providers({keyValue}:{keyValue:string}){
 const q=useData<AnyRow[]>("providers","/ai/providers",keyValue),u=useData<AnyRow>("usage","/ai/usage",keyValue);
 return <><Heading eyebrow="MODEL CONNECTIVITY" name="AI providers" desc="Provider availability and process-local usage telemetry. Settings are not editable here."/><div className="metrics"><Metric label="Known providers" value={q.data?.length??"—"} detail="Gateway adapters" icon={BrainCircuit}/><Metric label="Enabled providers" value={q.data?.filter(x=>x.enabled).length??"—"} detail="Available to gateway" icon={CheckCircle2}/><Metric label="Cloud consent" value="Opt-in" detail="Server + request consent" icon={LockKeyhole}/><Metric label="Local option" value="Ollama" detail="Local model adapter" icon={Cpu}/></div><Panel name="Provider registry" sub="Credential values are never returned by this endpoint.">{q.isLoading?<Empty text="Loading providers…"/>:q.isError?<Problem error={q.error} retry={()=>q.refetch()}/>:<Table headers={["Provider","Kind","Model","Availability"]} rows={(q.data||[]).map(x=>[x.name,x.kind,x.model||"Not configured",<Pill value={x.enabled?"enabled":"disabled"}/>])}/>}</Panel><Panel name="Usage telemetry" sub="Process-local counters. Estimated cost is not a billing record.">{u.isLoading?<Empty text="Loading usage…"/>:u.isError?<Problem error={u.error} retry={()=>u.refetch()}/>:<pre className="json">{JSON.stringify(u.data||{},null,2)}</pre>}</Panel></>
}
