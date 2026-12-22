import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
const derivePin=promisify(scrypt);

const PROBLEMS = {"problem-1":{"data":[[0,30,40,0],[1,37,52,19],[2,49,43,30],[3,52,64,16],[4,31,62,23],[5,52,33,11],[6,42,41,31],[7,52,41,15],[8,57,58,28],[9,62,42,14],[10,42,57,8],[11,27,68,7],[12,43,67,14],[13,58,27,19],[14,37,69,11],[15,61,33,26],[16,62,63,17],[17,63,69,6],[18,45,35,15]],"cap":160,"opt":212,"vehicles":2},"problem-2":{"data":[[0,145,215,0],[1,151,264,1100],[2,159,261,700],[3,130,254,800],[4,128,252,1400],[5,163,247,2100],[6,146,246,400],[7,161,242,800],[8,142,239,100],[9,163,236,500],[10,148,232,600],[11,128,231,1200],[12,156,217,1300],[13,129,214,1300],[14,146,208,300],[15,164,208,900],[16,141,206,2100],[17,147,193,1000],[18,164,193,900],[19,129,189,2500],[20,155,185,1800],[21,139,182,700]],"cap":6000,"opt":375,"vehicles":4},"problem-3":{"data":[[0,266,235,0],[1,295,272,125],[2,301,258,84],[3,309,260,60],[4,217,274,500],[5,218,278,300],[6,282,267,175],[7,242,249,350],[8,230,262,150],[9,249,268,1100],[10,256,267,4100],[11,265,257,225],[12,267,242,300],[13,259,265,250],[14,315,233,500],[15,329,252,150],[16,318,252,100],[17,329,224,250],[18,267,213,120],[19,275,192,600],[20,303,201,500],[21,208,217,175],[22,326,181,75]],"cap":4500,"opt":569,"vehicles":3},"problem-4":{"data":[[0,82,76,0],[1,96,44,19],[2,50,5,21],[3,49,8,6],[4,13,7,19],[5,29,89,7],[6,58,30,12],[7,84,39,16],[8,14,24,6],[9,2,39,16],[10,3,82,8],[11,5,10,14],[12,98,52,21],[13,84,25,16],[14,61,59,3],[15,1,65,22],[16,88,51,18],[17,91,2,19],[18,19,32,1],[19,93,3,24],[20,50,93,8],[21,98,14,12],[22,5,42,4],[23,42,9,8],[24,61,62,24],[25,9,97,24],[26,80,55,2],[27,57,69,20],[28,23,15,15],[29,20,70,2],[30,85,60,14],[31,98,5,9]],"cap":100,"opt":784,"vehicles":5},"problem-5":{"data":[[0,292,495,0],[1,298,427,700],[2,309,445,400],[3,307,464,400],[4,336,475,1200],[5,320,439,40],[6,321,437,80],[7,322,437,2000],[8,323,433,900],[9,324,433,600],[10,323,429,750],[11,314,435,1500],[12,311,442,150],[13,304,427,250],[14,293,421,1600],[15,296,418,450],[16,261,384,700],[17,297,410,550],[18,315,407,650],[19,314,406,200],[20,321,391,400],[21,321,398,300],[22,314,394,1300],[23,313,378,700],[24,304,382,750],[25,295,402,1400],[26,283,406,4000],[27,279,399,600],[28,271,401,1000],[29,264,414,500],[30,277,439,2500],[31,290,434,1700],[32,319,433,1100]],"cap":8000,"opt":835,"vehicles":4},"problem-6":{"data":[[0,35,31,0],[1,77,13,26],[2,95,51,11],[3,91,15,22],[4,65,93,18],[5,51,17,10],[6,41,57,9],[7,39,39,12],[8,70,102,10],[9,74,94,12],[10,81,97,19],[11,77,95,5],[12,84,14,18],[13,48,60,7],[14,98,54,14],[15,92,18,14],[16,42,42,20],[17,52,18,7],[18,44,42,4],[19,48,44,11],[20,80,22,3],[21,42,58,22],[22,73,105,15],[23,81,101,69],[24,102,58,26],[25,82,18,20],[26,96,58,12],[27,98,18,22],[28,84,16,9],[29,44,44,23],[30,73,103,7],[31,96,16,17],[32,46,48,3],[33,92,16,18],[34,44,64,18],[35,98,22,9],[36,96,52,4],[37,46,64,20],[38,77,103,24],[39,104,54,3],[40,58,20,4],[41,46,64,4],[42,73,103,23],[43,94,16,17]],"cap":100,"opt":909,"vehicles":7},"problem-7":{"data":[[0,30,40,0],[1,37,52,7],[2,49,49,30],[3,52,64,16],[4,20,26,9],[5,40,30,21],[6,21,47,15],[7,17,63,19],[8,31,62,23],[9,52,33,11],[10,51,21,5],[11,42,41,19],[12,31,32,29],[13,5,25,23],[14,12,42,21],[15,36,16,10],[16,52,41,15],[17,27,23,3],[18,17,33,41],[19,13,13,9],[20,57,58,28],[21,62,42,8],[22,42,57,8],[23,16,57,16],[24,8,52,10],[25,7,38,28],[26,27,68,7],[27,30,48,15],[28,43,67,14],[29,58,48,6],[30,58,27,19],[31,37,69,11],[32,38,46,12],[33,46,10,23],[34,61,33,26],[35,62,63,17],[36,63,69,6],[37,32,22,9],[38,45,35,15],[39,59,15,14],[40,5,6,7],[41,10,17,27],[42,21,10,13],[43,5,64,11],[44,30,15,16]],"cap":150,"opt":510,"vehicles":5},"problem-8":{"data":[[0,75,55,0],[1,7,75,12],[2,77,1,26],[3,51,25,1],[4,81,25,20],[5,59,37,2],[6,93,45,13],[7,43,21,20],[8,35,53,7],[9,77,63,10],[10,37,13,15],[11,37,51,7],[12,27,31,24],[13,95,31,10],[14,87,43,12],[15,23,65,23],[16,9,51,13],[17,73,81,19],[18,3,1,9],[19,41,61,12],[20,29,81,6],[21,51,95,9],[22,49,25,22],[23,81,53,18],[24,7,51,19],[25,21,5,20],[26,91,35,24],[27,17,81,10],[28,61,69,4],[29,27,97,20],[30,83,23,15],[31,21,93,13],[32,59,31,12],[33,27,53,3],[34,9,91,7],[35,11,27,18],[36,59,41,3],[37,67,1,23],[38,77,39,1],[39,47,29,17],[40,3,89,13],[41,33,87,6],[42,17,45,22],[43,91,41,20],[44,23,3,21],[45,97,61,2]],"cap":100,"opt":914,"vehicles":7},"problem-9":{"data":[[0,47,5,0],[1,1,19,20],[2,97,35,14],[3,23,79,5],[4,77,87,11],[5,3,9,22],[6,5,27,25],[7,41,53,2],[8,51,87,18],[9,67,73,10],[10,89,45,26],[11,71,99,14],[12,11,1,22],[13,85,85,9],[14,57,11,11],[15,57,85,18],[16,71,33,24],[17,61,13,15],[18,39,15,23],[19,13,59,16],[20,43,99,14],[21,87,73,8],[22,11,37,5],[23,21,11,12],[24,77,81,8],[25,3,63,16],[26,47,95,12],[27,53,75,15],[28,73,55,9],[29,81,71,2],[30,89,75,10],[31,11,9,2],[32,27,37,3],[33,95,59,20],[34,63,63,3],[35,37,21,13],[36,33,47,25],[37,23,63,23],[38,13,55,8],[39,47,93,16],[40,45,43,9],[41,83,7,14],[42,69,91,4],[43,13,11,13],[44,37,15,7],[45,53,59,16],[46,97,83,18],[47,75,31,16]],"cap":100,"opt":1073,"vehicles":7},"problem-10":{"data":[[0,49,53,0],[1,59,1,21],[2,17,83,8],[3,85,57,11],[4,47,21,7],[5,1,21,21],[6,25,69,5],[7,75,63,13],[8,3,7,10],[9,56,26,9],[10,86,58,20],[11,8,8,7],[12,59,27,12],[13,64,2,23],[14,86,64,2],[15,28,72,4],[16,88,58,14],[17,18,90,12],[18,82,64,3],[19,22,92,5],[20,6,10,13],[21,10,24,5],[22,59,29,12],[23,52,24,2],[24,94,62,3],[25,76,68,18],[26,66,2,24],[27,90,58,4],[28,20,84,63],[29,50,22,19],[30,76,64,2],[31,63,33,9],[32,20,84,4],[33,59,31,9],[34,32,74,23],[35,48,24,6],[36,2,30,3],[37,10,8,12],[38,57,27,7],[39,68,6,17],[40,28,74,22],[41,63,35,26],[42,86,58,14],[43,90,62,9],[44,22,90,2],[45,6,28,16],[46,62,8,24],[47,59,35,4],[48,18,88,19],[49,30,76,11]],"cap":100,"opt":741,"vehicles":7}};
const ACTIONS = new Set(['login','session','logout','visit','save','admin_login','admin_session','admin_logout','admin_list','admin_detail']);
const EVENTS = new Set(['visit','move','shift','undo','reset','apply','algorithm_start','algorithm_finish','answer_view']);
const ALGORITHMS = new Set(['nn','sweep','savings']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const studentCookie='cvrp_student';
const adminCookie='cvrp_admin';
const studentRole='student-pin-v1';
const pinHash=async(pin,salt=randomBytes(16).toString('hex'))=>salt+':'+(await derivePin(createHmac('sha256',process.env.CVRP_SESSION_SECRET).update(pin).digest(),salt,32)).toString('hex');
function digest(value){return createHash('sha256').update(value).digest();}
function same(a,b){return typeof a==='string'&&typeof b==='string'&&timingSafeEqual(digest(a),digest(b));}
function sign(role,id,ttl){
 const encoded=Buffer.from(JSON.stringify({role,id,exp:Date.now()+ttl*1000})).toString('base64url');
 return encoded+'.'+createHmac('sha256',process.env.CVRP_SESSION_SECRET).update(encoded).digest('base64url');
}
function session(req,cookie,role){
 const token=(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookie+'='))?.slice(cookie.length+1);
 if(!token||token.length>1024)return null;
 try{
  const [encoded,sig,extra]=token.split('.');
  if(extra||!same(sig,createHmac('sha256',process.env.CVRP_SESSION_SECRET).update(encoded).digest('base64url')))return null;
  const value=JSON.parse(Buffer.from(encoded,'base64url').toString('utf8'));
  return value.role===role&&value.exp>Date.now()?value:null;
 }catch{return null;}
}
export function authenticatedStudentId(req){
 const auth=session(req,studentCookie,studentRole);
 return auth&&UUID.test(auth.id||'')?auth.id:null;
}
function setCookie(res,name,value,age){
 res.setHeader('Set-Cookie',name+'='+value+'; Max-Age='+age+'; Path=/; HttpOnly; Secure; SameSite=Strict');
}
export async function db(path,method='GET',body){
 const response=await fetch(process.env.CVRP_DB_URL+'/rest/v1/'+path,{method,headers:{
  apikey:process.env.CVRP_DB_PUBLISHABLE_KEY,'x-cvrp-server-key':process.env.CVRP_DB_SERVER_KEY,
  'Content-Type':'application/json',Prefer:'return=representation'
 },...(body===undefined?{}:{body:JSON.stringify(body)})});
 if(!response.ok){const error=new Error('Database request failed');error.status=response.status;throw error;}
 return response.status===204?null:response.json();
}
const eq=(key,value)=>key+'=eq.'+encodeURIComponent(value);
const studentById=async id=>(await db('cvrp_students?select=id,student_number,name&'+eq('id',id)))[0];
async function readStudent(id){
 const student=await studentById(id);
 if(!student)return null;
 const progress=await db('cvrp_progress?select=*&'+eq('student_id',id)+'&order=updated_at.desc');
 return {student,progress};
}
function evaluate(problem,groups,provisional=false){
 const p=PROBLEMS[problem];
 if(!p||!Array.isArray(groups)||groups.length<2||groups.length>(provisional?p.data.length:p.vehicles+1)||(!provisional&&groups.length!==p.vehicles+1)||groups.some(r=>!Array.isArray(r)))throw new Error('Invalid route');
 const ids=groups.flat(),customers=p.data.slice(1).map(d=>d[0]),points=new Map(p.data.map(d=>[d[0],d]));
 if(ids.length!==customers.length||new Set(ids).size!==customers.length||ids.some(id=>!Number.isInteger(id)||id===0||!points.has(id)))throw new Error('Invalid deliveries');
 let distance=0,over=0;
 for(const route of groups.slice(1)){
  let prev=0,load=0;
  for(const id of [...route,0]){
   const a=points.get(prev),b=points.get(id);distance+=Math.round(Math.hypot(a[1]-b[1],a[2]-b[2]));if(id)load+=b[3];prev=id;
  }
  if(load>p.cap)over++;
 }
 return {assigned:customers.length-groups[0].length,distance,feasible:!groups[0].length&&!over&&groups.slice(1).filter(r=>r.length).length<=p.vehicles};
}
export async function handleLearning(req,res,allowAdminLogin=false){
 res.setHeader('Cache-Control','private, no-store');
 res.setHeader('X-Content-Type-Options','nosniff');
 if(req.method!=='POST'){res.setHeader('Allow','POST');return res.status(405).json({error:'METHOD'});}
 if(!process.env.CVRP_DB_URL||!process.env.CVRP_DB_PUBLISHABLE_KEY||!process.env.CVRP_DB_SERVER_KEY||!process.env.CVRP_SESSION_SECRET||!process.env.CVRP_RECORDS_ADMIN_PASSWORD)return res.status(503).json({error:'UNAVAILABLE'});
 const body=req.body;
 if(!body||typeof body!=='object'||!ACTIONS.has(body.action))return res.status(400).json({error:'INVALID'});
 // Same-origin cookie-based actions reject explicit foreign origins.
 if(req.headers.origin&&req.headers.origin!=='https://'+req.headers.host)return res.status(403).json({error:'ORIGIN'});
 try{
  const action=body.action;
  if(action==='admin_login'){
   if(!allowAdminLogin)return res.status(404).json({error:'NOT_FOUND'});
   if(typeof body.password!=='string'||body.password.length>128||!same(body.password,process.env.CVRP_RECORDS_ADMIN_PASSWORD))return res.status(401).json({error:'PASSWORD'});
   setCookie(res,adminCookie,sign('admin','records',3600),3600);return res.status(200).json({ok:true});
  }
  if(action==='admin_logout'){setCookie(res,adminCookie,'',0);return res.status(200).json({ok:true});}
  if(action.startsWith('admin_')){
   if(!session(req,adminCookie,'admin'))return res.status(401).json({error:'ADMIN_REQUIRED'});
   if(action==='admin_session')return res.status(200).json({ok:true});
   if(action==='admin_list'){
    const page=Number.isInteger(body.page)&&body.page>=0&&body.page<100000?body.page:0;
    const limit=100;
    const students=await db('cvrp_students?select=id,student_number,name,created_at,last_seen_at&order=last_seen_at.desc,id.asc&limit='+limit+'&offset='+page*limit);
    return res.status(200).json({students,hasMore:students.length===limit});
   }
   if(!UUID.test(body.studentId||''))return res.status(400).json({error:'INVALID'});
   const detail=await readStudent(body.studentId);
   if(!detail)return res.status(404).json({error:'NOT_FOUND'});
   const page=Number.isInteger(body.page)&&body.page>=0&&body.page<100000?body.page:0,limit=100;
   const activity=await db('cvrp_activity?select=id,problem_id,event_type,algorithm,assigned,distance,feasible,groups,created_at&'+eq('student_id',body.studentId)+'&order=created_at.desc,id.desc&limit='+limit+'&offset='+page*limit);
   return res.status(200).json({...detail,activity,hasMore:activity.length===limit});
  }
  if(action==='login'){
   const number=typeof body.studentNumber==='string'?body.studentNumber.normalize('NFKC').trim():'';
   const name=typeof body.name==='string'?body.name.normalize('NFC').trim().replace(/\s+/g,' '):'';
   if(!/^[A-Za-z0-9_-]{1,32}$/.test(number)||!name||name.length>60||/[\u0000-\u001f\u007f]/.test(name))return res.status(400).json({error:'IDENTITY'});
   const pin=body.pin;
   if(typeof pin!=='string'||!/^\d{4}$/.test(pin))return res.status(400).json({error:'PIN_FORMAT'});
   let row=(await db('cvrp_students?select=id,student_number,name,pin_hash&'+eq('student_number',number)))[0];
   if(row&&row.name!==name)return res.status(401).json({error:'IDENTITY'});
   if(!row||!row.pin_hash){
    if(body.setup!==true)return res.status(409).json({error:'PIN_SETUP'});
    if(body.confirmPin!==pin)return res.status(400).json({error:'PIN_CONFIRM'});
    const hash=await pinHash(pin);
    if(!row){
     try{row=(await db('cvrp_students','POST',{student_number:number,name,pin_hash:hash}))[0];}
     catch(error){if(error.status!==409)throw error;}
    }else{
     const rows=await db('cvrp_students?'+eq('id',row.id)+'&pin_hash=is.null','PATCH',{pin_hash:hash});
     if(rows.length)row=rows[0];else row=null;
    }
    if(!row)row=(await db('cvrp_students?select=id,student_number,name,pin_hash&'+eq('student_number',number)))[0];
   }
   if(!row||row.name!==name||!row.pin_hash)return res.status(401).json({error:'IDENTITY'});
   const attemptKey=createHmac('sha256',process.env.CVRP_SESSION_SECRET).update('pin-attempt:'+number).digest('hex');
   const allowed=await db('rpc/cvrp_reserve_pin_attempt','POST',{p_key:attemptKey});
   if(!allowed)return res.status(429).json({error:'PIN_LIMIT'});
   const actualHash=await pinHash(pin,row.pin_hash.split(':')[0]);
   if(!same(actualHash,row.pin_hash))return res.status(401).json({error:'IDENTITY'});
   await db('cvrp_pin_attempts?'+eq('student_key',attemptKey),'PATCH',{attempts:0});
   await db('cvrp_students?'+eq('id',row.id),'PATCH',{last_seen_at:new Date().toISOString()});
   const record=await readStudent(row.id);
   const ttl=30*24*60*60;
   setCookie(res,studentCookie,sign(studentRole,row.id,ttl),ttl);
   return res.status(200).json(record);
  }
  if(action==='logout'){setCookie(res,studentCookie,'',0);return res.status(200).json({ok:true});}
  const auth=session(req,studentCookie,studentRole);
  if(!auth||!UUID.test(auth.id||''))return res.status(401).json({error:'LOGIN_REQUIRED'});
  if(action==='session'){
   const record=await readStudent(auth.id);
   if(!record)return res.status(401).json({error:'LOGIN_REQUIRED'});
   return res.status(200).json(record);
  }
  if(action==='save'||action==='visit'){
   const {problem,eventId,revision,type,algorithm,groups,eventGroups}=body;
   if(!PROBLEMS[problem]||!UUID.test(eventId||'')||!Number.isInteger(revision)||revision<0||!EVENTS.has(type)||(algorithm!==null&&algorithm!==undefined&&!ALGORITHMS.has(algorithm)))return res.status(400).json({error:'INVALID'});
   let state,event;
   try{state=evaluate(problem,groups);event=evaluate(problem,eventGroups??groups,type==='algorithm_finish');}
   catch{return res.status(400).json({error:'ROUTE'});}
   const result=await db('rpc/cvrp_save_event','POST',{p_student:auth.id,p_problem:problem,p_event:eventId,p_revision:revision,p_type:type,p_algorithm:algorithm??null,p_groups:groups,p_assigned:state.assigned,p_distance:state.distance,p_feasible:state.feasible,p_event_groups:eventGroups??groups,p_event_assigned:event.assigned,p_event_distance:event.distance,p_event_feasible:event.feasible});
   if(result.conflict)return res.status(409).json({error:'CONFLICT',progress:result.progress});
   return res.status(200).json(result);
  }
  return res.status(400).json({error:'INVALID'});
 }catch{ return res.status(503).json({error:'UNAVAILABLE'}); }
}

export default function handler(req,res){return handleLearning(req,res);}
