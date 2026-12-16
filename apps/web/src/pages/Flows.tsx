type RecordValue = Record<string,unknown>;
type Ratio = {numerator:string;denominator:string};
type Observed = {flow_id:string;event_time_utc:string;src_ip:string;src_port:number;dst_ip:string;dst_port:number;transport:string;
  duration_ms:number;orig_bytes:string;resp_bytes:string;orig_packets:string;resp_packets:string};
type Inference = {kind:'statistical-anomaly';inference_id:string;flow_id:string;observed_measurement:string;threshold:Ratio;
  score:Ratio;explanation:string;baseline:{baseline_start:string;baseline_end:string;sample_count:number;median:Ratio;mad:Ratio;scale:Ratio}};
type Label = {kind:'analyst-classification';label_id:string;classification:'benign'|'suspicious'|'confirmed_attack'|'unknown';sequence:number};
type Source = {workspace_id:string;batch_id:string;partition_id:string;source_row_number:number;input_digest_sha256:string;result_sha256:string};
export type ReviewRow = {observed:Observed;inference_status:'statistical-anomaly'|'no-statistical-finding'|'not-evaluated';inference:Inference|null;finding_source:Source|null;analyst_label:Label|null};
export type ReviewPage = {view:'review';data_kind:'flow-review';label_revision:number;revision:number;workspace_id:string;total:number;offset:number;limit:number;next_offset:number|null;
  evaluation_status:string;items:ReviewRow[]};
const object = (v:unknown):v is RecordValue => !!v && typeof v==='object' && !Array.isArray(v);
const number = (v:unknown):v is number => typeof v==='number' && Number.isSafeInteger(v) && v>=0;
const hash = (v:unknown):v is string => typeof v==='string' && /^[a-f0-9]{64}$/.test(v);
const dec = (v:unknown):v is string => typeof v==='string' && /^(0|[1-9]\d{0,31})$/.test(v);
const str = (v:unknown,max=128):v is string => typeof v==='string' && v.length>0 && v.length<=max && !/[\u0000-\u001f\u007f]/.test(v);
const ratio = (v:unknown):v is Ratio => object(v) && dec(v.numerator) && dec(v.denominator) && v.denominator!=='0';
const utc = (v:unknown):v is string => typeof v==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v) && Number.isFinite(Date.parse(v)) && new Date(v).toISOString()===v;

export function validReview(value:unknown):value is ReviewPage {
  if(!object(value)||value.schema_version!==1||value.kind!=='private-api-receipt'||value.view!=='review'||value.data_kind!=='flow-review'||
    value.committed!==false||!str(value.workspace_id)||!number(value.revision)||value.revision<1||!number(value.label_revision)||value.label_revision>256||
    !number(value.total)||value.total>1000||!number(value.offset)||value.offset>value.total||!number(value.limit)||value.limit<1||value.limit>50||
    !Array.isArray(value.items)||value.items.length!==Math.min(value.limit,value.total-value.offset)||
    value.next_offset!==(value.offset+value.limit<value.total?value.offset+value.limit:null)||
    !['complete','partial','BASELINE_NO_EVALUATION','BASELINE_INSUFFICIENT_HISTORY'].includes(String(value.evaluation_status))||
    !hash(value.feature_table_sha256)||!Array.isArray(value.partition_ids)||value.partition_ids.length>32||!value.partition_ids.every(hash)||
    !object(value.window)||!utc(value.window.baseline_start)||!utc(value.window.baseline_end)||!utc(value.window.evaluation_end)||
    !(value.window.baseline_start<value.window.baseline_end&&value.window.baseline_end<value.window.evaluation_end))return false;
  const ids=new Set<string>();const labelRevision=value.label_revision;const workspace=value.workspace_id;
  const partitionIds=value.partition_ids;const window=value.window;
  const unavailable=String(value.evaluation_status).startsWith('BASELINE_');
  if(unavailable?value.inference_sha256!==null:!hash(value.inference_sha256))return false;
  return value.items.every(row=>{
    if(!object(row)||!object(row.observed))return false;
    const o=row.observed;
    if(!hash(o.flow_id)||ids.has(o.flow_id)||!utc(o.event_time_utc)||o.event_time_utc<String(window.baseline_end)||o.event_time_utc>=String(window.evaluation_end)||
      !str(o.src_ip)||!str(o.dst_ip)||!number(o.src_port)||o.src_port>65535||!number(o.dst_port)||o.dst_port>65535||
      !['tcp','udp','icmp','icmpv6','sctp'].includes(String(o.transport))||!number(o.duration_ms)||
      ![o.orig_bytes,o.resp_bytes,o.orig_packets,o.resp_packets].every(dec)||
      Object.keys(o).length!==12)return false;
    ids.add(o.flow_id);
    if(!['statistical-anomaly','no-statistical-finding','not-evaluated'].includes(String(row.inference_status))||
       (unavailable&&row.inference_status!=='not-evaluated'))return false;
    if(row.inference_status==='statistical-anomaly'){
      const i=row.inference,s=row.finding_source;
      if(!object(i)||i.kind!=='statistical-anomaly'||i.flow_id!==o.flow_id||!hash(i.inference_id)||
        i.event_time_utc!==o.event_time_utc||i.transport!==o.transport||i.metric!=='total_bytes'||
        !dec(i.observed_measurement)||BigInt(i.observed_measurement)!==BigInt(String(o.orig_bytes))+BigInt(String(o.resp_bytes))||
        !ratio(i.threshold)||!ratio(i.score)||!str(i.explanation,512)||!object(i.baseline)||
        i.baseline.baseline_start!==window.baseline_start||i.baseline.baseline_end!==window.baseline_end||
        !number(i.baseline.sample_count)||i.baseline.sample_count<5||!ratio(i.baseline.median)||!ratio(i.baseline.mad)||!ratio(i.baseline.scale)||
        !object(s)||s.workspace_id!==workspace||!str(s.batch_id)||!hash(s.partition_id)||!partitionIds.includes(s.partition_id)||
        !number(s.source_row_number)||s.source_row_number<1||!hash(s.input_digest_sha256)||!hash(s.result_sha256))return false;
    }else if(row.inference!==null||row.finding_source!==null)return false;
    const l=row.analyst_label;
    return l===null||(object(l)&&l.kind==='analyst-classification'&&hash(l.label_id)&&number(l.sequence)&&l.sequence>0&&l.sequence<=labelRevision&&
      ['benign','suspicious','confirmed_attack','unknown'].includes(String(l.classification)));
  });
}

const classification=(l:Label|null)=>l===null?'Unlabelled':{benign:'Benign',suspicious:'Suspicious',confirmed_attack:'Confirmed attack (analyst)',unknown:'Unknown (analyst)'}[l.classification];
const inference=(s:ReviewRow['inference_status'])=>({'statistical-anomaly':'Statistical anomaly','no-statistical-finding':'No statistical finding','not-evaluated':'Not evaluated'}[s]);
const rational=(v:Ratio)=>v.denominator==='1'?v.numerator:v.numerator+' / '+v.denominator;
function CountBars({title,counts}:{title:string;counts:[string,number][]}){
  const max=Math.max(1,...counts.map(([,n])=>n));
  return <section aria-label={title}><h3>{title}</h3><p>Counts for this page only. Categories are independent across charts.</p>
    <ul className="review-bars">{counts.map(([name,n])=><li key={name}><span>{name}: {n}</span><div aria-hidden="true" className="review-track"><span style={{width:(100*n/max)+'%'}}/></div></li>)}</ul></section>;
}

export function Flows({page}:{page:ReviewPage}){
  const rows=page.items;
  const stat=['statistical-anomaly','no-statistical-finding','not-evaluated'] as const;
  const labels=['benign','suspicious','confirmed_attack','unknown'] as const;
  const statCounts=stat.map(s=>[inference(s),rows.filter(r=>r.inference_status===s).length] as [string,number]);
  const labelCounts=labels.map(s=>[classification({kind:'analyst-classification',classification:s,label_id:'',sequence:1}),rows.filter(r=>r.analyst_label?.classification===s).length] as [string,number]);
  labelCounts.push(['Unlabelled',rows.filter(r=>r.analyst_label===null).length]);
  return <section aria-label="Flow review" className="flow-review">
    <h3>Observed flows and independent assessments</h3>
    <p>Observation revision {page.revision} · Analyst label revision {page.label_revision}. A statistical anomaly is not a confirmed attack. A confirmed attack label is an analyst assertion, not a detector verdict.</p>
    {page.evaluation_status==='BASELINE_INSUFFICIENT_HISTORY'&&<p>Insufficient historical observations — statistical evaluation unavailable.</p>}
    {page.evaluation_status==='BASELINE_NO_EVALUATION'&&<p>No observations in the evaluation window.</p>}
    {page.evaluation_status==='partial'&&<p>Partial evaluation — some protocols lack enough history.</p>}
    {rows.length===0?<p>No flows on this authorized page.</p>:<>
      <CountBars title="Statistical inference counts" counts={statCounts}/>
      <CountBars title="Analyst classification counts" counts={labelCounts}/>
      <table aria-label="Flow review table" className="quality-table"><thead><tr><th scope="col">Observed flow</th><th scope="col">Statistical inference</th><th scope="col">Analyst classification</th></tr></thead>
        <tbody>{rows.map(r=><tr key={r.observed.flow_id}><th scope="row"><time>{r.observed.event_time_utc}</time><br/>{r.observed.transport} · {(BigInt(r.observed.orig_bytes)+BigInt(r.observed.resp_bytes)).toString()} bytes
          <details><summary>Inspect flow</summary><p>Flow ID: {r.observed.flow_id}</p><p>{r.observed.src_ip}:{r.observed.src_port} → {r.observed.dst_ip}:{r.observed.dst_port}</p>
          <p>Duration: {r.observed.duration_ms} ms · Origin: {r.observed.orig_bytes} bytes / {r.observed.orig_packets} packets · Response: {r.observed.resp_bytes} bytes / {r.observed.resp_packets} packets</p></details></th>
          <td>{inference(r.inference_status)}{r.inference&&<details><summary>Explain finding</summary><p>{r.inference.explanation}</p><p>Measurement: {r.inference.observed_measurement} bytes; threshold: {rational(r.inference.threshold)} bytes; score: {rational(r.inference.score)}</p>
          <p>Baseline: {r.inference.baseline.baseline_start} to {r.inference.baseline.baseline_end}; {r.inference.baseline.sample_count} samples; median {rational(r.inference.baseline.median)}; MAD {rational(r.inference.baseline.mad)}</p>
          <p>Inference: {r.inference.inference_id}</p>{r.finding_source&&<p>Batch {r.finding_source.batch_id}, source row {r.finding_source.source_row_number}; partition {r.finding_source.partition_id}; source SHA-256 {r.finding_source.input_digest_sha256}</p>}</details>}</td>
          <td>{classification(r.analyst_label)}{r.analyst_label&&<details><summary>Label provenance</summary><p>Label ID: {r.analyst_label.label_id}; event {r.analyst_label.sequence}</p></details>}</td></tr>)}</tbody></table>
    </>}
  </section>;
}
