"use strict";
const $ = id => document.getElementById(id);
const severityOrder = ["high", "medium", "low", "info"];
const labels = {high:"High",medium:"Medium",low:"Low",info:"Informational"};
let selected = null, busy = false;
function element(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}
async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Request failed (" + response.status + ")");
  return data;
}
function notice(message, error=false) {
  $("notice").textContent = message;
  $("notice").classList.toggle("error", error);
}
function emptyRow(body, columns, message) {
  body.replaceChildren();
  const row = element("tr"), cell = element("td", message, "empty");
  cell.colSpan = columns; row.append(cell); body.append(row);
}
function dateLabel(value){return new Date(value).toLocaleString();}
function renderFindings() {
  const body = $("finding-rows");
  if (!selected) return;
  const severity = $("severity-filter").value;
  const list = selected.findings.filter(item => severity === "all" || item.severity === severity)
    .sort((a,b) => severityOrder.indexOf(a.severity)-severityOrder.indexOf(b.severity));
  if (!list.length) {emptyRow(body,4,"No findings match this filter.");return;}
  body.replaceChildren();
  for (const item of list) {
    const row = element("tr");
    const sev=element("td");sev.append(element("span",labels[item.severity],"sev "+item.severity));
    const finding=element("td");finding.append(element("strong",item.title),element("p",item.evidence),element("p",item.category));
    row.append(sev,finding,element("td",item.url),element("td",item.recommendation));body.append(row);
  }
}
function display(report) {
  selected=report;
  $("report-title").textContent=report.url;
  $("report-meta").textContent=(report.mode==="demo"?"Fictional demo · ":"Live authorized scan · ")+dateLabel(report.created_at);
  $("export").href="/api/scans/"+report.id+"/report";$("export").classList.remove("hidden");
  const chart=$("distribution");chart.replaceChildren();
  const max=Math.max(1,...severityOrder.map(s=>report.counts[s]));
  severityOrder.forEach(s=>{
    $(s).textContent=report.counts[s];
    const line=element("div",undefined,"bar-row"), progress=element("progress");
    progress.max=max;progress.value=report.counts[s];progress.className=s;
    progress.setAttribute("aria-label",labels[s]+" findings");
    line.append(element("span",labels[s]),progress,element("strong",report.counts[s]));chart.append(line);
  });
  $("pages-count").textContent=report.coverage.pages_checked;
  $("pages-limit").textContent="/ "+report.coverage.page_limit+" pages";
  $("coverage").max=report.coverage.page_limit;$("coverage").value=report.coverage.pages_checked;
  const pages=$("page-list");pages.replaceChildren();
  for(const page of report.pages){
    const row=element("div",undefined,"page-item");
    row.append(element("strong",page.status??"ERR",page.status===null||page.status>=400?"bad":""),element("span",page.url));
    pages.append(row);
  }
  $("severity-filter").value="all";renderFindings();
}
async function history() {
  const scans=await api("/api/scans");
  const body=$("history-rows");
  if(!scans.length){emptyRow(body,5,"No saved scans. Try a sample audit.");return;}
  body.replaceChildren();
  for(const scan of scans){
    const row=element("tr");
    const mode=element("td",scan.mode==="demo"?"Demo":"Live","mode-label");
    const findings=Object.values(scan.counts).reduce((a,b)=>a+b,0);
    const button=element("button","Open","secondary history-open");button.type="button";
    button.addEventListener("click",async()=>{try{display(await api("/api/scans/"+scan.id));$("overview").scrollIntoView();notice("Opened saved report.");}catch(e){notice(e.message,true);}});
    const action=element("td");action.append(button);
    row.append(element("td",scan.url),mode,element("td",dateLabel(scan.created_at)),element("td",findings),action);body.append(row);
  }
}
async function run(path, options, message) {
  if(busy)return;busy=true;$("scan-button").disabled=true;$("demo-button").disabled=true;notice(message);
  try{display(await api(path,options));notice("Audit complete. Report saved.");await history();}
  catch(e){notice(e.message,true);}
  finally{busy=false;$("scan-button").disabled=false;$("demo-button").disabled=false;}
}
$("scan-form").addEventListener("submit",e=>{
  e.preventDefault();
  run("/api/scans",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:$("url").value,authorized:$("authorized").checked})},"Inspecting authorized pages. This may take up to a minute…");
});
$("demo-button").addEventListener("click",()=>run("/api/demo",{method:"POST"},"Preparing fictional sample report…"));
$("severity-filter").addEventListener("change",renderFindings);
$("refresh").addEventListener("click",()=>history().catch(e=>notice(e.message,true)));
(async()=>{
  try{
    const health=await api("/api/health");$("connection").textContent=health.storage==="postgresql"?"● PostgreSQL connected":"● SQLite local mode";
    const config=await api("/api/config");$("scan-mode").textContent=config.live_enabled?"Live audit enabled":"Demo mode";
    $("scope").textContent=config.live_enabled?"Allowed: "+config.allowed_hosts.join(", "):"Live scanning is disabled until SCAN_ALLOWED_HOSTS is configured.";
    await history();
  }catch(e){$("connection").textContent="Service unavailable";notice(e.message,true);}
})();
