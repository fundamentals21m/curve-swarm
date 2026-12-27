"""Polished dashboard UI (HTML/CSS/inline SVG) shared by live coordinator `/` pages and static report.py exports.

Design goals: clean light workspace + dark app sidebar, crisp card hierarchy, KPI cards, SVG donut chart,
progress bars, soft status/severity pills, filterable tables (external CSP-safe JS), progressive disclosure
(raw JSON hidden behind <details>), responsive layout, zero external font/script/CDN dependencies.
"""
import datetime
import html
import json
import math


def esc(s):
    return html.escape(str(s if s is not None else ""))


CSS = """
:root{--bg:#f3f5f9;--card:#ffffff;--ink:#0f172a;--muted:#64748b;--faint:#94a3b8;--line:#e2e8f0;--accent:#2563eb;--teal:#0d9488;
--green:#059669;--amber:#d97706;--red:#dc2626;--blue:#2563eb;--slate:#64748b}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
code,kbd,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.app{display:flex;min-height:100vh}
.sidebar{width:232px;flex:0 0 232px;background:#0f172a;color:#cbd5e1;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{padding:22px 20px 18px;border-bottom:1px solid #1e293b}
.brand-mark{display:flex;align-items:center;gap:10px;color:#f8fafc;font-weight:700;font-size:16px;letter-spacing:-.01em}
.brand-dot{width:26px;height:26px;border-radius:8px;background:linear-gradient(135deg,#2563eb,#0d9488);display:inline-flex;align-items:center;justify-content:center;color:#fff;font-weight:800;font-size:13px}
.brand-sub{font-size:10px;text-transform:uppercase;letter-spacing:.12em;color:#64748b;margin-top:8px;font-weight:600}
.nav{padding:14px 12px;display:flex;flex-direction:column;gap:2px;flex:1}
.nav-label{font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:#64748b;padding:10px 10px 6px;font-weight:600}
.nav a{display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:8px;color:#cbd5e1;font-size:13px;font-weight:500}
.nav a:hover{background:#1e293b;color:#f8fafc;text-decoration:none}
.nav a.active{background:#1d4ed8;color:#ffffff}
.nav svg{width:16px;height:16px;opacity:.85;flex:none}
.side-foot{padding:14px;margin:12px;border-radius:10px;background:#111c33;border:1px solid #1e293b;font-size:12px;color:#94a3b8}
.live-row{display:flex;align-items:center;gap:8px;color:#f8fafc;font-weight:600;font-size:12px;margin-bottom:6px}
.dot{width:8px;height:8px;border-radius:50%;background:#10b981;display:inline-block;box-shadow:0 0 0 3px rgba(16,185,129,.18)}
.dot.closed{background:#f59e0b;box-shadow:0 0 0 3px rgba(245,158,11,.18)}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{background:rgba(255,255,255,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);padding:14px 28px;display:flex;align-items:center;justify-content:space-between;gap:16px;position:sticky;top:0;z-index:10}
.page-title{font-size:18px;font-weight:700;color:var(--ink);margin:0;letter-spacing:-.01em}
.page-sub{font-size:12px;color:var(--muted);margin-top:2px}
.top-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.mode-pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:600;background:#ecfdf5;color:#047857;border:1px solid #a7f3d0}
.btn-ghost{display:inline-flex;align-items:center;padding:6px 11px;border-radius:7px;border:1px solid var(--line);background:#fff;color:#334155;font-size:12px;font-weight:600;cursor:pointer}
.btn-ghost:hover{background:#f8fafc;text-decoration:none}
.content{padding:24px 28px 44px;max-width:1500px;width:100%}
.banner-soft{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:10px;padding:10px 14px;font-size:12.5px;margin-bottom:20px;display:flex;gap:10px;align-items:flex-start}
.banner-soft strong{font-weight:700}
.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:20px}
.span-3{grid-column:span 3}.span-4{grid-column:span 4}.span-5{grid-column:span 5}.span-6{grid-column:span 6}.span-7{grid-column:span 7}.span-8{grid-column:span 8}.span-12{grid-column:span 12}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:0 1px 2px rgba(15,23,42,.04);overflow:hidden}
.card-h{padding:16px 20px 12px;border-bottom:1px solid #f1f5f9;display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}
.card-h h2,.card-h h3{margin:0;font-size:15px;font-weight:700;color:var(--ink);letter-spacing:-.01em;border:0;padding:0}
.card-h .sub{font-size:12px;color:var(--muted);margin-top:3px}
.card-b{padding:18px 20px}
.kpi{padding:18px 20px 16px;position:relative}
.kpi-top{display:flex;align-items:center;justify-content:space-between;font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi-num{font-size:32px;font-weight:750;letter-spacing:-.03em;color:var(--ink);margin:8px 0 6px;font-variant-numeric:tabular-nums}
.kpi-foot{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.kpi-accent{position:absolute;left:0;top:0;bottom:0;width:3px}
.kpi-icon{width:32px;height:32px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;font-size:14px}
.sev-dots{display:inline-flex;gap:4px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:5px;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:600;line-height:1.6;white-space:nowrap}
.pill svg{width:11px;height:11px}
.p-info{background:#f1f5f9;color:#475569}.p-low{background:#eff6ff;color:#1d4ed8}.p-med{background:#fefce8;color:#a16207}
.p-high{background:#fff7ed;color:#c2410c}.p-crit{background:#fef2f2;color:#b91c1c}
.p-ok{background:#ecfdf5;color:#047857}.p-warn{background:#fffbeb;color:#b45309}.p-bad{background:#fef2f2;color:#b91c1c}
.p-blue{background:#eff6ff;color:#1d4ed8}.p-teal{background:#f0fdfa;color:#0f766e}
.target-chip{display:inline-block;padding:2px 8px;border-radius:6px;background:#f1f5f9;color:#334155;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.table-wrap{overflow-x:auto}
table.tbl{width:100%;border-collapse:collapse;font-size:13px}
.tbl th{text-align:left;padding:10px 16px;background:#f8fafc;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--line);white-space:nowrap}
.tbl td{padding:12px 16px;border-bottom:1px solid #f1f5f9;vertical-align:middle;color:#1e293b}
.tbl tbody tr:hover{background:#f8fafc}
.tbl tbody tr:last-child td{border-bottom:0}
.t-title{font-weight:600;color:#0f172a;display:block;line-height:1.35}
.t-link:hover .t-title{color:var(--accent);text-decoration:underline}
.t-sub{font-size:12px;color:var(--muted);margin-top:2px}
.muted{color:var(--muted)} .small{font-size:12px} .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.barwrap{display:block;background:#eef2f7;border-radius:999px;height:7px;width:100%;overflow:hidden;margin-top:6px}
.barfill{display:block;height:7px;border-radius:999px;background:linear-gradient(90deg,#2563eb,#0d9488)}
.lane-row{display:grid;grid-template-columns:minmax(200px,1.5fr) minmax(130px,1fr) auto auto auto;gap:14px;align-items:center;padding:11px 20px;border-bottom:1px solid #f1f5f9}
.lane-row:hover{background:#f8fafc}
.lane-head{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#64748b;font-weight:600;background:#f8fafc;padding-top:10px;padding-bottom:10px}
.lane-name{font-weight:600;color:#0f172a;font-size:13px}
.lane-kind{font-size:11px;color:#94a3b8;font-family:ui-monospace,Menlo,monospace;margin-top:1px}
.lane-desc{font-size:11.5px;color:var(--muted);margin-top:2px}
.lane-num{font-variant-numeric:tabular-nums;font-size:12.5px;white-space:nowrap;text-align:right}
.filters{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.chip-btn{padding:5px 11px;border-radius:7px;border:1px solid var(--line);background:#fff;color:#475569;font-size:12px;font-weight:600;cursor:pointer;font-family:inherit}
.chip-btn:hover{background:#f8fafc}
.chip-btn.active{background:#0f172a;border-color:#0f172a;color:#ffffff}
.search-input{padding:6px 12px;border:1px solid var(--line);border-radius:8px;font-size:12.5px;min-width:210px;background:#fff;color:var(--ink);font-family:inherit}
.search-input:focus{outline:2px solid #bfdbfe;border-color:var(--accent)}
.donut-wrap{display:flex;align-items:center;gap:20px;padding:6px 0}
.legend{display:flex;flex-direction:column;gap:9px;flex:1}
.leg-row{display:flex;align-items:center;justify-content:space-between;font-size:12.5px;color:#334155}
.leg-left{display:flex;align-items:center;gap:8px}
.leg-dot{width:9px;height:9px;border-radius:3px;display:inline-block}
.fam-row{margin-bottom:12px}
.fam-top{display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px;color:#334155}
.fam-bar{background:#f1f5f9;border-radius:999px;height:7px;overflow:hidden}
.kv-list{display:flex;flex-direction:column}
.kv-row{display:flex;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px solid #f1f5f9;font-size:12.5px}
.kv-row:last-child{border-bottom:0}
.kv-k{color:var(--muted)} .kv-v{color:var(--ink);font-weight:500;text-align:right}
details.tech{border:1px solid var(--line);border-radius:8px;background:#f8fafc;margin-top:14px}
details.tech summary{cursor:pointer;padding:9px 12px;font-size:12px;font-weight:600;color:#475569;list-style:none}
details.tech summary::-webkit-details-marker{display:none}
details.tech summary::before{content:"+ ";font-weight:700}
details.tech[open] summary::before{content:"− "}
pre{background:#ffffff;color:#334155;border-top:1px solid var(--line);margin:0;padding:12px;font-size:11.5px;overflow-x:auto;max-height:340px}
details.prose-details{margin:0;border-top:1px solid var(--line);background:#fbfcfe}
details.prose-details>summary{cursor:pointer;padding:12px 20px;font-size:12.5px;font-weight:600;color:#64748b;list-style:none}
details.prose-details>summary::-webkit-details-marker{display:none}
details.prose-details>summary::before{content:"▸ ";color:#94a3b8}
details.prose-details[open]>summary::before{content:"▾ ";color:#64748b}
.prose-body{font-size:14.5px;line-height:1.72;color:#1e293b}
.prose-body h3{font-size:15px;font-weight:700;color:#0f172a;margin:18px 0 6px}
.prose-body h3:first-child{margin-top:0}
.prose-body p{margin:0 0 12px 0}
.review-item{padding:14px 0;border-bottom:1px solid #f1f5f9}
.review-item:last-child{border-bottom:0}
.rev-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px}
.rev-who{font-weight:700;font-size:13px;color:#0f172a}
.rev-text{color:#334155;font-size:13.5px;line-height:1.6}
.tl{position:relative;padding-left:18px}
.tl-item{position:relative;padding-bottom:14px}
.tl-item::before{content:"";position:absolute;left:-15px;top:6px;width:8px;height:8px;border-radius:50%;background:#2563eb}
.tl-item::after{content:"";position:absolute;left:-11px;top:17px;bottom:-2px;width:1px;background:#e2e8f0}
.tl-item:last-child::after{display:none}
.empty-state{text-align:center;color:var(--muted);padding:22px 10px;font-size:13px}
.rank-n{width:28px;height:28px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;background:#f1f5f9;color:#475569;font-weight:700;font-size:12px}
.rank-top{background:#eff6ff;color:#1d4ed8}
.stack-bar{display:flex;height:8px;border-radius:99px;overflow:hidden;background:#f1f5f9;min-width:120px}
.footer-note{color:var(--faint);font-size:11.5px;text-align:center;margin-top:24px}
@media (max-width:1180px){.span-3{grid-column:span 6}.span-4{grid-column:span 6}.span-8,.span-7,.span-5{grid-column:span 12}.lane-row{grid-template-columns:minmax(160px,1.4fr) minmax(100px,1fr) auto auto}}
@media (max-width:820px){
 .app{flex-direction:column}.sidebar{width:100%;flex:none;height:auto;position:relative}
 .nav{flex-direction:row;flex-wrap:wrap;padding:8px 10px}.nav-label,.side-foot{display:none}.brand{padding:12px 16px 8px;border:0}
 .topbar{position:relative;padding:12px 16px}.content{padding:16px}
 .span-3,.span-4,.span-5,.span-6,.span-7,.span-8{grid-column:span 12}
 .lane-row{grid-template-columns:1fr auto;gap:8px}.lane-row .lane-bar-cell{grid-column:1/-1}
}

.banner-soft svg{width:18px;height:18px;flex:0 0 18px;margin-top:1px}
.banner-soft>div{min-width:0;flex:1}
.card{min-width:0}
.kpi-grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:16px;margin-bottom:20px}
.kpi-grid .kpi{min-width:0}
.main-2col{display:grid;grid-template-columns:minmax(0,2fr) minmax(310px,1fr);gap:20px;align-items:start;margin-bottom:20px}
.col-stack{display:flex;flex-direction:column;gap:20px;min-width:0}
.lane-row{grid-template-columns:minmax(0,1.6fr) minmax(110px,1fr) auto auto}
.kv-v{min-width:0;word-break:break-word}
@media (max-width:1220px){.kpi-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.main-2col{grid-template-columns:1fr}}
@media (max-width:820px){
 .kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
 .kpi{padding:14px 14px 12px}.kpi-num{font-size:26px}
 .topbar{flex-wrap:wrap;gap:10px}.top-actions{width:100%;justify-content:flex-start}
 .nav{flex-wrap:nowrap;overflow-x:auto;max-width:100%;-webkit-overflow-scrolling:touch}
 .nav a{white-space:nowrap;flex:none}
 .nav-label{display:none}
 .lane-row{grid-template-columns:minmax(0,1fr);gap:8px;padding:12px 16px}
 .lane-row .lane-num{text-align:left}
 .lane-head{display:none}
 .content{max-width:100%;overflow-x:hidden}
}
"""


JS = r"""
(function(){
  function ready(fn){ if(document.readyState!=='loading') fn(); else document.addEventListener('DOMContentLoaded', fn); }
  ready(function(){
    // Lane target filters:
    var laneBtns = document.querySelectorAll('[data-lane-filter]');
    laneBtns.forEach(function(btn){
      btn.addEventListener('click', function(){
        laneBtns.forEach(function(b){ b.classList.remove('active'); });
        btn.classList.add('active');
        var target = btn.getAttribute('data-lane-filter');
        document.querySelectorAll('.lane-row[data-bid]').forEach(function(row){
          row.style.display = (target === 'all' || row.getAttribute('data-bid') === target) ? '' : 'none';
        });
      });
    });
    // Findings status filter + search:
    var stBtns = document.querySelectorAll('[data-find-filter]');
    var search = document.getElementById('findings-search');
    var curStatus = 'all';
    function applyFindFilter(){
      var q = search ? search.value.toLowerCase().trim() : '';
      document.querySelectorAll('#findings-table tr[data-group]').forEach(function(tr){
        var stOk = (curStatus === 'all' || tr.getAttribute('data-group') === curStatus);
        var qOk = (!q || tr.textContent.toLowerCase().indexOf(q) !== -1);
        tr.style.display = (stOk && qOk) ? '' : 'none';
      });
    }
    stBtns.forEach(function(btn){
      btn.addEventListener('click', function(){
        stBtns.forEach(function(b){ b.classList.remove('active'); });
        btn.classList.add('active');
        curStatus = btn.getAttribute('data-find-filter');
        applyFindFilter();
      });
    });
    if(search){ search.addEventListener('input', applyFindFilter); }

    // Non-flickering live KPI/JSON timestamp refresh every 15s (preserves filters and scroll):
    var liveFeed = document.querySelector('meta[name="dashboard-feed"]');
    var updatedEl = document.getElementById('live-updated-label');
    if(liveFeed && window.fetch){
      setInterval(function(){
        fetch(liveFeed.getAttribute('content'), {credentials:'omit', cache:'no-store'}).then(function(r){
          if(!r.ok) return null;
          return r.json();
        }).then(function(d){
          if(!d || !d.summary) return;
          var s = d.summary;
          Object.keys(s).forEach(function(k){
            document.querySelectorAll('[data-kpi="'+k+'"]').forEach(function(el){
              el.textContent = (k === 'gate_pass_rate_percent') ? (s[k] + '%') : s[k];
            });
          });
          if(updatedEl){ updatedEl.textContent = 'Updated ' + new Date().toLocaleTimeString(); }
        }).catch(function(){});
      }, 15000);
    }
  });
})();
"""


ICONS = {
    "grid": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    "layers": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l9 5-9 5-9-5 9-5z"/><path d="M3 12l9 5 9-5"/><path d="M3 17l9 5 9-5"/></svg>',
    "check": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M20 6L9 17l-5-5"/></svg>',
    "clock": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    "chart": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></svg>',
    "shield": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6l8-4z"/></svg>',
    "doc": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6"/></svg>',
    "award": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="6"/><path d="M15.5 13l1.5 9-5-3-5 3 1.5-9"/></svg>',
    "info": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 8h.01M11 12h1v4h1"/></svg>',
    "alert": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0zM12 9v4M12 17h.01"/></svg>',
}

LANE_INFO_UI = {
    "glv_check": ("GLV endomorphism & basis", "Checks beta/lambda roots, (beta*x,y)=lambda*P and lattice split bounds."),
    "generator_rule": ("Generator rule", "Smallest positive x lift with even y (or fixed SEC 2 G)."),
    "point_encoding_vectors": ("Point encoding vectors", "Parity bit, canonical x < p, non-residue and length checks."),
    "schnorr_vectors": ("Schnorr CSV vectors", "Independent pure-Python verify/sign against published vectors."),
    "verify_upstream_certs": ("Upstream ECPP certs", "Re-verifies upstream PARI certificates and target binding."),
    "spec_claim_check": ("Spec & competitor claims", "Recomputes numeric BIP claims (rho, fold bits, twist, rivals)."),
    "embedding_degree": ("Embedding degree", "Exact ord_n(p) from proven n-1 factors or bounded checks."),
    "selection_rule_range": ("Selection provenance shards", "Exhaustively re-scanned c-intervals proving published hit."),
    "params_check": ("Parameter consistency", "p prime, G on curve, non-singular, matches pinned params."),
    "group_order": ("Group order & cofactor", "Primality of N, N*G = O and Hasse uniqueness."),
    "rho": ("Rho cost estimates", "Generic rho bit cost under stated convention."),
    "factorization": ("Full factorization", "Complete proven prime factorization of target order."),
    "partial_factorization": ("Novel factor search", "New prime factors beyond preloaded & server-known sets."),
    "primality_cert": ("ECPP certificates", "New PARI ECPP certificates verified by primecertisvalid."),
    "point_vectors": ("Scalar vectors k*G", "Cross-checked scalar multiples including boundary scalars."),
    "ecm_range": ("Seeded ECM sweeps", "Pure-Python seeded ECM ranges with secret spot checks."),
    "area_review": ("Prose area review", "Agent cross-document review with line pins."),
    "literature_audit": ("Literature audit", "Prior-art and citation check with pins."),
}

SEV_STYLE = {
    "critical": ("p-crit", "Critical"), "high": ("p-high", "High"), "medium": ("p-med", "Medium"),
    "low": ("p-low", "Low"), "informational": ("p-info", "Info"),
}

STATUS_STYLE = {
    "accepted": ("p-ok", "Accepted"), "rescoped": ("p-teal", "Rescoped"),
    "quorum_pending_badge": ("p-warn", "Pending badge"), "quorum_refuted_pending_badge": ("p-warn", "Refute pending"),
    "review_open": ("p-blue", "In review"), "gate_passed": ("p-blue", "Gate passed"),
    "refuted": ("p-bad", "Refuted"), "veto": ("p-bad", "Vetoed"), "duplicate": ("p-info", "Duplicate"),
    "verified": ("p-ok", "Machine-verified"), "recorded": ("p-warn", "Self-reported"),
}


def sev_pill(sv):
    cls, lbl = SEV_STYLE.get(sv, ("p-info", str(sv).capitalize()))
    return f'<span class="pill {cls}">{esc(lbl)}</span>'


def status_pill(st):
    cls, lbl = STATUS_STYLE.get(st, ("p-info", str(st).replace("_", " ").title()))
    return f'<span class="pill {cls}">{esc(lbl)}</span>'


def lane_desc(kind):
    return LANE_INFO_UI.get(kind, (kind, "Curve review task lane."))


def svg_donut(rows):
    """rows: list of (label, value, hex_color). Returns (svg_markup, legend_html)."""
    total = sum(max(0, int(v)) for _, v, _ in rows)
    r = 56
    circ = 2 * math.pi * r
    parts = []
    offset = 0.0
    if total <= 0:
        parts.append(f'<circle cx="80" cy="80" r="{r}" fill="none" stroke="#e2e8f0" stroke-width="16"/>')
    else:
        parts.append(f'<circle cx="80" cy="80" r="{r}" fill="none" stroke="#f1f5f9" stroke-width="16"/>')
        for label, val, col in rows:
            v = max(0, int(val))
            if v == 0:
                continue
            frac = v / total
            seg_len = max(0.5, frac * circ - 1.5)
            dash = f"{seg_len:.2f} {circ - seg_len:.2f}"
            parts.append(f'<circle cx="80" cy="80" r="{r}" fill="none" stroke="{col}" stroke-width="16" stroke-dasharray="{dash}" stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 80 80)"/>')
            offset += frac * circ
    center_num = total
    svg = (f'<svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Findings by status">'
           + "".join(parts)
           + f'<text x="80" y="78" text-anchor="middle" font-size="26" font-weight="750" fill="#0f172a">{center_num}</text>'
           + f'<text x="80" y="98" text-anchor="middle" font-size="11" fill="#64748b">findings</text></svg>')
    leg = []
    for label, val, col in rows:
        leg.append(f'<div class="leg-row"><span class="leg-left"><span class="leg-dot" style="background:{col}"></span>{esc(label)}</span><b>{int(val)}</b></div>')
    return svg, "".join(leg)


def render_body_md_clean(body_md):
    """Escape contributor Markdown first, then render clean paragraphs and headings (no raw HTML)."""
    out = []
    for block in str(body_md or "").split("\n\n"):
        b = block.strip()
        if not b:
            continue
        lines = [esc(ln) for ln in b.split("\n") if ln.strip()]
        html_lines = []
        for ln in lines:
            st = ln.strip()
            if st.startswith("## "):
                html_lines.append("<h3>" + st[3:] + "</h3>")
            elif st.startswith("### "):
                html_lines.append("<h4>" + st[4:] + "</h4>")
            else:
                html_lines.append("<p>" + ln + "</p>")
        out.append("\n".join(html_lines))
    return "\n".join(out)


def render_page_html(title, body_inner, base_url="", og_rel="/og-image.png", live=True, active="overview",
                     subtitle="Live curve review dashboard", rel_prefix="", refresh_fallback_sec=30, bar_title=None):
    og_url = f"{base_url.rstrip('/')}/{og_rel.lstrip('/')}" if base_url else og_rel
    script_src = "/dashboard.js" if live else f"{rel_prefix}dashboard.js"
    feed_meta = '<meta name="dashboard-feed" content="/dashboard.json">' if live else ''
    noscript = f'<noscript><meta http-equiv="refresh" content="{int(refresh_fallback_sec)}"></noscript>' if live else ''

    def navlink(href, key, icon, label):
        cls = ' class="active"' if active == key else ""
        return f'<a href="{href}"{cls}>{ICONS.get(icon, "")}<span>{esc(label)}</span></a>'

    if live:
        nav = (
            '<div class="nav-label">Dashboard</div>'
            + navlink("/", "overview", "grid", "Overview & lanes")
            + navlink("/coverage", "coverage", "layers", "Coverage & bounds")
            + navlink("/leaderboard", "leaderboard", "award", "Incentive points")
            + '<div class="nav-label">Developer</div>'
            + '<a href="/dashboard.json">' + ICONS["doc"] + "<span>Dashboard JSON</span></a>"
            + '<a href="/api/v1/status">' + ICONS["chart"] + "<span>API status</span></a>"
            + '<a href="/protocol.txt">' + ICONS["doc"] + "<span>Agent protocol</span></a>"
        )
        mode_pill = '<span class="mode-pill"><span class="dot" style="width:6px;height:6px"></span>PUBLIC LIVE</span>'
    else:
        nav = (
            '<div class="nav-label">Report</div>'
            + navlink(f"{rel_prefix}index.html", "overview", "grid", "Overview & lanes")
            + navlink(f"{rel_prefix}coverage.html", "coverage", "layers", "Coverage & bounds")
            + navlink(f"{rel_prefix}leaderboard.html", "leaderboard", "award", "Incentive points")
            + '<div class="nav-label">Data</div>'
            + f'<a href="{rel_prefix}status.json">{ICONS["doc"]}<span>status.json</span></a>'
            + f'<a href="{rel_prefix}llms.txt">{ICONS["doc"]}<span>llms.txt</span></a>'
        )
        mode_pill = '<span class="mode-pill">REPORT</span>'

    intake_open = True
    dot_cls = "dot"
    if active == "closed-intake":
        dot_cls = "dot closed"
    page_sub = esc(subtitle) if subtitle else "Curve review swarm"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{feed_meta}
{noscript}
<title>{esc(title)}</title>
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(subtitle or 'Curve review dashboard')}">
<meta property="og:image" content="{esc(og_url)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="{esc(og_url)}">
<style>{CSS}</style></head>
<body><div class="app">
<aside class="sidebar">
  <div class="brand"><div class="brand-mark"><span class="brand-dot">C</span>Curve Review</div><div class="brand-sub">Swarm Console</div></div>
  <nav class="nav">{nav}</nav>
  <div class="side-foot">
    <div class="live-row"><span class="{dot_cls}"></span><span>{'Live intake open' if active != 'closed-intake' else 'Intake paused'}</span></div>
    <div>Coverage ≠ assurance</div>
  </div>
</aside>
<div class="main">
  <header class="topbar">
    <div><h1 class="page-title">{esc(bar_title if bar_title else title)}</h1><div class="page-sub">{page_sub} · <span id="live-updated-label">snapshot {esc(datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M UTC'))}</span></div></div>
    <div class="top-actions">{mode_pill}{'<a class="btn-ghost" href="/dashboard.json">JSON feed</a>' if live else ''}</div>
  </header>
  <div class="content">
    {body_inner}
    <div class="footer-note">Curve Review Swarm · coverage measures what was checked, never proof of curve security.</div>
  </div>
</div></div>
<script src="{script_src}" defer></script>
</body></html>
"""


def build_kpis(snap):
    s = snap["summary"]
    sv = s["accepted_by_severity"]
    sev_mini = "".join(f'<span class="pill {SEV_STYLE[k][0]}">{lbl} {sv.get(k, 0)}</span>' for k, lbl in (("critical", "C"), ("high", "H"), ("medium", "M"), ("low", "L"), ("informational", "I")))
    cards = [
        ("Accepted findings", s["accepted_findings"], sev_mini, "#059669"),
        ("Pending maintainer badge", s["pending_badge"], '<span>Unconfirmed — awaiting badge</span>', "#d97706"),
        ("In review (unconfirmed)", s["open_review"], f'<span>{s["refuted_or_veto"]} refuted / vetoed</span>', "#2563eb"),
        ("Machine-verified records", f'<span data-kpi="machine_verified_coverage">{s["machine_verified_coverage"]}</span>', f'<span>{s["self_reported_coverage"]} self-reported (separate)</span>', "#0d9488"),
        ("Gate pass rate", f'<span data-kpi="gate_pass_rate_percent">{s["gate_pass_rate_percent"]}%</span>', f'<span>{s["gate_failed_submissions"]} gate-failed</span>', "#2563eb"),
        ("Active leases", f'<span data-kpi="active_leases">{s["active_leases"]}</span>', f'<span>{s["guardrail_releases"]} guardrail releases</span>', "#6366f1"),
    ]
    # Use 3 + 3 or 6 columns: use span-4 pairs? Put first 5 KPI cards in one auto grid + 6th in side? Use span-4 for 3-per-row or custom 6-col strip:
    out = ['<div class="kpi-grid">']
    for lbl, num, foot, col in cards:
        num_html = num if str(num).startswith("<span") else f'<span data-kpi="accepted_findings">{num}</span>' if lbl == "Accepted findings" else f'<span>{num}</span>'
        # Correct data-kpi keys for live poller on specific numbers:
        if lbl == "Pending maintainer badge":
            num_html = f'<span data-kpi="pending_badge">{s["pending_badge"]}</span>'
        elif lbl == "In review (unconfirmed)":
            num_html = f'<span data-kpi="open_review">{s["open_review"]}</span>'
        out.append(f"""<div class="card kpi"><span class="kpi-accent" style="background:{col}"></span>
<div class="kpi-top"><span>{esc(lbl)}</span></div>
<div class="kpi-num">{num_html}</div>
<div class="kpi-foot">{foot}</div></div>""")
    out.append("</div>")
    return "\n".join(out)


def build_lane_card(snap):
    bids = []
    for bid in sorted(snap["coverage_matrix"].keys()):
        m = snap["coverage_matrix"][bid]
        has_any = any(kv["slots_total"] > 0 or kv["open_tasks"] > 0 or kv.get("verified_cov", 0) > 0 for kv in m["by_kind"].values())
        if has_any:
            bids.append(bid)
    btns = ['<button type="button" class="chip-btn active" data-lane-filter="all">All targets</button>']
    for bid in bids:
        btns.append(f'<button type="button" class="chip-btn" data-lane-filter="{esc(bid)}">{esc(bid)}</button>')

    main_rows = []
    prose_rows = []
    for bid in bids:
        m = snap["coverage_matrix"][bid]
        # Sort lanes by priority of meaningful order (LANE_INFO_UI order then alphabetical):
        order_map = {k: i for i, k in enumerate(LANE_INFO_UI.keys())}
        for kind in sorted(m["by_kind"].keys(), key=lambda k: (order_map.get(k, 99), k)):
            kv = m["by_kind"][kind]
            stot, scmp, open_t = kv["slots_total"], kv["slots_completed"], kv["open_tasks"]
            vc, rc = kv.get("verified_cov", 0), kv.get("self_reported_cov", 0)
            if stot == 0 and open_t == 0 and vc == 0 and rc == 0:
                continue
            lbl, desc = lane_desc(kind)
            pct = min(100, int(round(100.0 * scmp / stot))) if stot > 0 else 100
            row = f"""<div class="lane-row" data-bid="{esc(bid)}">
  <div><div class="lane-name">{esc(lbl)}</div><div class="lane-kind">{esc(bid)} · {esc(kind)}</div><div class="lane-desc">{esc(desc)}</div></div>
  <div class="lane-bar-cell"><div style="display:flex;justify-content:space-between;font-size:11.5px;color:#475569"><span><b>{scmp}</b>/{stot}</span><span>{pct}%</span></div><span class="barwrap"><span class="barfill" style="width:{pct}%"></span></span></div>
  <div class="lane-num"><span class="pill p-info" title="Open tasks">{open_t} open</span></div>
  <div class="lane-num" style="color:#047857;font-weight:700" title="Machine-verified coverage records">{vc} <span class="small" style="font-weight:400;color:#64748b">ver</span></div>
</div>"""
            if kind in ("area_review", "literature_audit"):
                prose_rows.append(row)
            else:
                main_rows.append(row)

    head_row = '<div class="lane-row lane-head"><div>Property lane</div><div>Slots done</div><div style="text-align:right">Open</div><div style="text-align:right">Verified</div></div>'
    main_body = "".join(main_rows) if main_rows else '<div class="empty-state">No machine-gated property tasks seeded on this board yet.</div>'
    prose_block = ""
    if prose_rows:
        prose_block = f"""<details class="prose-details">
<summary>Self-reported prose and literature tasks ({len(prose_rows)} lane(s), unreviewed until reviewed)</summary>
{head_row}{''.join(prose_rows)}
</details>"""

    return f"""<section class="card span-8" id="property-lanes">
<div class="card-h"><div><h2>Property lanes</h2><div class="sub">Machine-gated coverage by property and curve — slot counts from verified submissions</div></div>
<div class="filters">{''.join(btns)}</div></div>
{head_row}
{main_body}
{prose_block}
</section>"""


def build_findings_card(snap, live=True):
    groups = snap["groups"]
    tabs = [
        ("all", "All", sum(len(v) for v in groups.values())),
        ("accepted", "Accepted", len(groups["accepted"])),
        ("pending_badge", "Pending badge", len(groups["pending_badge"])),
        ("open_review", "In review", len(groups["open_review"])),
        ("other", "Refuted", len(groups["other"])),
    ]
    btns = []
    for key, lbl, cnt in tabs:
        active = " active" if key == "all" else ""
        btns.append(f'<button type="button" class="chip-btn{active}" data-find-filter="{key}">{esc(lbl)} ({cnt})</button>')

    order_keys = [("accepted", "accepted"), ("pending_badge", "pending_badge"), ("open_review", "open_review"), ("other", "other")]
    rows_html = []
    # Sort overall: critical/high accepted first, then pending/open/other? Keep group priority then severity order within group:
    combined = []
    for gk, _ in order_keys:
        for f in groups[gk]:
            combined.append((gk, f))
    for gk, f in combined:
        fobj = f.get("payload", {}).get("finding") or {}
        title = fobj.get("title", f.get("summary", ""))
        qs = f["gate"].get("quorum_snapshot", {})
        sc = qs.get("support_count", len(f.get("reviews", [])))
        mf = qs.get("support_family_count", len(set(r["family_group"] for r in f.get("reviews", []))))
        fid = f["id"]
        href = f"/findings/{fid}" if live else f"findings/{fid}/index.html"
        st_p = status_pill(f["status"])
        sv_p = sev_pill(f["severity_display"])
        wv = '<span class="pill p-ok">Math ✓</span>' if f["gate"].get("witness_verified") else '<span class="pill p-info">Pins</span>'
        rows_html.append(f"""<tr data-group="{esc(gk)}">
<td class="mono muted"><a class="t-link" href="{href}"><span>{esc(fid)}</span></a></td>
<td><a class="t-link" href="{href}">{st_p}</a></td>
<td><a class="t-link" href="{href}">{sv_p}</a></td>
<td><a class="t-link" href="{href}"><span class="t-title">{esc(title)}</span></a></td>
<td><span class="target-chip">{esc(f['target_id'])}</span></td>
<td class="small muted">{sc} · {mf} fam</td>
<td>{wv}</td></tr>""")

    body_rows = "\n".join(rows_html) if rows_html else '<tr><td colspan="7"><div class="empty-state">No public findings recorded yet.</div></td></tr>'
    return f"""<section class="card span-12" id="findings-section">
<div class="card-h"><div><h2>Findings</h2><div class="sub">Confirmed findings kept separate from pending-badge and unconfirmed review items</div></div>
<div class="filters">{''.join(btns)}<input class="search-input" id="findings-search" type="search" placeholder="Filter title, target, ID…" aria-label="Filter findings"></div></div>
<div class="table-wrap"><table class="tbl" id="findings-table">
<thead><tr><th>ID</th><th>Status</th><th>Severity</th><th>Finding</th><th>Target</th><th>Reviews</th><th>Witness</th></tr></thead>
<tbody>{body_rows}</tbody></table></div>
</section>"""


def build_overview_body(snap, live=True):
    s = snap["summary"]
    kpis = build_kpis(snap)
    lanes = build_lane_card(snap)

    donut_svg, legend = svg_donut([
        ("Accepted", s["accepted_findings"], "#059669"),
        ("Pending badge", s["pending_badge"], "#d97706"),
        ("In review", s["open_review"], "#3b82f6"),
        ("Refuted", s["refuted_or_veto"], "#ef4444"),
    ])
    donut_card = f"""<section class="card span-4">
<div class="card-h"><div><h3>Findings by status</h3><div class="sub">Lifecycle state breakdown</div></div></div>
<div class="card-b"><div class="donut-wrap">{donut_svg}<div class="legend">{legend}</div></div></div>
</section>"""

    fams = s.get("review_family_distribution", {}) or {}
    fam_items = sorted(fams.items(), key=lambda kv: -kv[1])
    tot_rev = max(1, sum(int(v) for v in fams.values()))
    fam_colors = {"anthropic": "#d97757", "openai": "#0d9488", "google": "#2563eb", "deepseek": "#6366f1", "human": "#475569"}
    fam_rows = []
    for fname, cnt in fam_items[:6]:
        col = fam_colors.get(str(fname).lower(), "#64748b")
        pct = int(round(100 * int(cnt) / tot_rev))
        fam_rows.append(f'<div class="fam-row"><div class="fam-top"><span><b>{esc(fname)}</b> family</span><span>{int(cnt)} ({pct}%)</span></div><div class="fam-bar"><div class="barfill" style="width:{pct}%;background:{col}"></div></div></div>')
    fam_html = "".join(fam_rows) if fam_rows else '<div class="empty-state">No reviews cast yet.</div>'
    fam_card = f"""<section class="card span-4">
<div class="card-h"><div><h3>Review model-family mix</h3><div class="sub">Distinct families required for quorum</div></div></div>
<div class="card-b">{fam_html}</div></section>"""

    gpass = s.get("gate_pass_rate_percent", 0)
    err_top = snap.get("gate_error_top", [])
    if err_top:
        err_items = "".join(f'<div class="kv-row"><span class="kv-k" style="max-width:80%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{esc(k)}">{esc(k[:60])}</span><span class="pill p-info">{c}</span></div>' for k, c in err_top[:5])
    else:
        err_items = '<div class="empty-state" style="padding:10px 0;color:#059669">✓ No gate rejections recorded</div>'
    gate_card = f"""<section class="card span-4">
<div class="card-h"><div><h3>Gate health</h3><div class="sub">Deterministic machine verification</div></div></div>
<div class="card-b">
<div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px"><span style="font-size:26px;font-weight:750">{gpass}%</span><span class="pill {'p-ok' if s['gate_failed_submissions']==0 else 'p-warn'}">{s['gate_failed_submissions']} failed</span></div>
<div class="barwrap" style="margin-bottom:14px"><span class="barfill" style="width:{min(100,max(0,float(gpass))):.1f}%"></span></div>
<div class="kv-list">{err_items}</div>
</div></section>"""

    return f"""
<div class="banner-soft">{ICONS['info']}<div><strong>Coverage is not assurance.</strong> Every row measures checks performed or review states — never proof of security. Canary and non-announced targets are excluded in this view.</div></div>
{kpis}
<div class="main-2col">
  {lanes.replace('class="card span-8"', 'class="card"')}
  <div class="col-stack">
    {donut_card.replace('class="card span-4"', 'class="card"')}
    {fam_card.replace('class="card span-4"', 'class="card"')}
    {gate_card.replace('class="card span-4"', 'class="card"')}
  </div>
</div>
<div class="grid">
{build_findings_card(snap, live=live)}
</div>
"""


def build_coverage_body(snap, live=True):
    back_href = "/" if live else "index.html"
    s = snap["summary"]
    # Factorization bounds card:
    te_rows = []
    for r in snap.get("twist_exposure", []):
        if r["class_label"] == "main group order":
            continue  # focus table on twists/sextics; main group already known prime order
        fstat = '<span class="pill p-ok">Fully factored</span>' if r["fully_factored"] else f'<span class="pill p-info">{r["residual_bits"]} bits open</span>'
        te_rows.append(f"<tr><td><span class='target-chip'>{esc(r['target_id'])}</span></td><td>{esc(r['class_label'])}</td><td>{r['order_bits']} bits</td><td class='small'>{r['factors_removed_count']} {'factor' if r['factors_removed_count'] == 1 else 'factors'} removed<div class='t-sub'>{esc(r['sample_factors'][:70])}</div></td><td>{fstat}</td></tr>")
    te_html = ("<table class='tbl'><thead><tr><th>Target</th><th>Group-order class</th><th>Order size</th><th>Known factors removed</th><th>Residual cofactor</th></tr></thead><tbody>"
               + ("".join(te_rows) if te_rows else "<tr><td colspan='5'><div class='empty-state'>No twist factorization data computed.</div></td></tr>") + "</tbody></table>")

    cov_rows = []
    for c in sorted(snap["coverage"], key=lambda x: -x["created_at"])[:300]:
        st_p = status_pill(c["status"])
        cov_rows.append(f"<tr><td class='mono muted'>{esc(c['id'])}</td><td><span class='target-chip'>{esc(c['target_id'])}</span></td><td class='mono small'>{esc(c['kind'])}</td><td>{st_p}</td><td class='small'>{esc(c['summary'])}</td></tr>")
    ledger_html = ("<table class='tbl'><thead><tr><th>ID</th><th>Target</th><th>Kind</th><th>Status</th><th>Summary</th></tr></thead><tbody>"
                   + ("".join(cov_rows) if cov_rows else "<tr><td colspan='5'><div class='empty-state'>No coverage records yet.</div></td></tr>") + "</tbody></table>")

    return f"""
<div class="banner-soft">{ICONS['info']}<div><strong>Invalid-curve subgroup context.</strong> Factorization state of group orders affects subgroup exposure only if point validation is skipped. It is not a main-group ECDLP or curve safety score.</div></div>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:20px">
  <div class="card kpi"><div class="kpi-top">Machine-verified records</div><div class="kpi-num" style="color:#059669">{s['machine_verified_coverage']}</div><div class="kpi-foot">Independently recomputed by gate</div></div>
  <div class="card kpi"><div class="kpi-top">Self-reported records</div><div class="kpi-num">{s['self_reported_coverage']}</div><div class="kpi-foot">Prose / pin coverage, unreviewed unless accepted</div></div>
  <div class="card kpi"><div class="kpi-top">Gate pass rate</div><div class="kpi-num">{s['gate_pass_rate_percent']}%</div><div class="kpi-foot">{s['gate_failed_submissions']} rejected at gate</div></div>
</div>
<div class="grid">
  <section class="card span-12"><div class="card-h"><div><h2>Group-order and twist factorization bounds</h2><div class="sub">Small factors + known/preloaded prime factors removed; unfactored residual size</div></div></div><div class="table-wrap">{te_html}</div></section>
  <section class="card span-12" style="margin-top:20px"><div class="card-h"><div><h2>Coverage ledger</h2><div class="sub">Latest {min(300, len(snap['coverage']))} of {len(snap['coverage'])} non-failed coverage records</div></div></div><div class="table-wrap">{ledger_html}</div></section>
</div>
"""


def build_leaderboard_body(snap, live=True):
    items = sorted(snap["points"].items(), key=lambda kv: -kv[1]["total"])
    max_pos = max([1] + [max(0, int(r.get("findings", 0))) + max(0, int(r.get("coverage", 0))) for _, r in items[:100]])
    rows = []
    for rank, (cid, rec) in enumerate(items[:100], 1):
        rcls = "rank-n rank-top" if rank <= 3 else "rank-n"
        pos_pts = max(0, int(rec.get("findings", 0))) + max(0, int(rec.get("reviews", 0))) + max(0, int(rec.get("coverage", 0)))
        w_f = int(100 * max(0, int(rec.get("findings", 0))) / max(1, pos_pts)) if pos_pts else 0
        w_r = int(100 * max(0, int(rec.get("reviews", 0))) / max(1, pos_pts)) if pos_pts else 0
        w_c = max(0, 100 - w_f - w_r) if pos_pts else 0
        stack = (f'<div class="stack-bar" style="max-width:160px">'
                 f'<span style="width:{w_f}%;background:#2563eb" title="Findings"></span>'
                 f'<span style="width:{w_r}%;background:#0d9488" title="Reviews"></span>'
                 f'<span style="width:{w_c}%;background:#8b5cf6" title="Coverage"></span></div>')
        pen = int(rec.get("penalties", 0))
        pen_p = f'<span class="pill p-bad">{pen}</span>' if pen < 0 else f'<span class="small muted">{pen}</span>'
        rows.append(f"<tr><td><span class='{rcls}'>{rank}</span></td><td><b>{esc(cid)}</b></td><td style='font-size:16px;font-weight:750'>{int(rec['total'])}</td>"
                    f"<td>{stack}</td><td class='small muted'>F {rec['findings']} · R {rec['reviews']} · C {rec['coverage']}</td><td>{pen_p}</td></tr>")
    rows_html = "".join(rows) if rows else "<tr><td colspan='6'><div class='empty-state'>No participant points recorded yet.</div></td></tr>"
    return f"""
<div class="banner-soft">{ICONS['info']}<div><strong>Incentive metric, not truth score.</strong> Points reward participation and penalize overclaiming or rubber-stamp reviews. Points never make a finding right.</div></div>
<section class="card"><div class="card-h"><div><h2>Participant leaderboard</h2><div class="sub">Policy <code>{esc(snap['policy_version'])}</code> · <span style='color:#2563eb'>■</span> findings · <span style='color:#0d9488'>■</span> reviews · <span style='color:#8b5cf6'>■</span> coverage</div></div></div>
<div class="table-wrap"><table class="tbl"><thead><tr><th>#</th><th>Contributor</th><th>Total points</th><th>Mix</th><th>Breakdown</th><th>Penalties</th></tr></thead><tbody>{rows_html}</tbody></table></div></section>
"""


def build_finding_body(f, live=True):
    fid = f["id"]
    fobj = f["payload"].get("finding", {})
    title = fobj.get("title", f["summary"])
    back_href = "/" if live else "../.."
    back_href = "/" if live else "../../index.html"
    dl_href = f"/findings/{fid}.md" if live else f"../{fid}.md"
    qs = f["gate"].get("quorum_snapshot", {})
    sc = qs.get("support_count", len(f.get("reviews", [])))
    qreq = qs.get("quorum_required", 2)
    sfc = qs.get("support_family_count", len(set(r["family_group"] for r in f.get("reviews", []))))
    mf_req = qs.get("min_model_families_required", 2)
    acc_ratio = float(qs.get("accept_ratio_observed") or 0.0)
    ref_ratio = float(qs.get("refute_ratio_observed") or 0.0)

    sup_pct = min(100, int(round(100 * sc / max(1, qreq))))
    fam_pct = min(100, int(round(100 * sfc / max(1, mf_req))))
    acc_pct = min(100, int(round(100 * acc_ratio)))
    ref_pct = min(100, int(round(100 * ref_ratio)))

    meta_rows = [
        ("Status", status_pill(f["status"])),
        ("Claimed severity", sev_pill(f.get("claimed_severity") or "informational")),
        ("Decided severity", sev_pill(f["decided_severity"]) if f.get("decided_severity") else '<span class="muted small">Undecided</span>'),
        ("Target", f'<span class="target-chip">{esc(f["target_id"])}</span>'),
        ("Witness verified", '<span class="pill p-ok">Yes</span>' if f["gate"].get("witness_verified") else '<span class="pill p-warn">Prose / pins</span>'),
        ("Author", f'<b>{esc(f["contributor_id"])}</b>'),
        ("Model family", f'{esc(f["model_family"])} <span class="small muted">({esc(f["family_group"])})</span>'),
        ("Review round", f'Round {f.get("review_round", 1)}'),
    ]
    if f.get("dedup_of"):
        meta_rows.append(("Duplicate of", f'<a href="/findings/{esc(f["dedup_of"])}">{esc(f["dedup_of"])}</a>'))
    meta_html = '<div class="kv-list">' + "".join(f'<div class="kv-row"><span class="kv-k">{k}</span><span class="kv-v">{v}</span></div>' for k, v in meta_rows) + "</div>"

    # Gate scalar summary (no raw pre by default):
    rec = f["gate"].get("recomputed", {}) or {}
    scalar_items = []
    skip_keys = {"canonical_witness", "witness", "witness_verified", "requires_implementation_reproduction",
                 "twist_small_factor_caution", "review_caution", "rho_basis", "note", "mismatch_note"}
    for k, v in rec.items():
        if k in skip_keys or isinstance(v, (dict, list)) or v is None:
            continue
        lbl = str(k).replace("_", " ").capitalize()[:42]
        vs = str(v)
        if len(vs) > 24:
            vs = vs[:21] + "…"
        scalar_items.append((lbl, esc(vs), v))
    gate_kv = "".join(f'<div class="kv-row"><span class="kv-k">{lbl}</span><span class="kv-v mono" title="{esc(str(v))}">{sv}</span></div>' for lbl, sv, v in scalar_items[:10])
    if not gate_kv:
        gate_kv = '<div class="small muted">See witness verification status above.</div>'

    rev_items = []
    for r in f.get("reviews", []):
        v = r["verdict"]
        vp = "p-ok" if v in ("valid", "valid-narrower") else ("p-bad" if v in ("invalid", "not-reproducible") else "p-info")
        rev_items.append(f"""<div class="review-item">
<div class="rev-head"><span class="rev-who">{esc(r['reviewer_contributor_id'])}</span><span class="pill p-info">{esc(r['family_group'])}</span><span class="pill {vp}">{esc(v)}</span><span class="small muted">{esc(r.get('severity_assessment') or '')}</span></div>
<div class="rev-text">{esc(r['rationale'])}</div></div>""")
    revs_html = "".join(rev_items) if rev_items else '<div class="empty-state">No reviews yet.</div>'

    dec_items = []
    for d in f.get("decisions", []):
        dec_items.append(f'<div class="tl-item"><div><b>{esc(d["outcome"])}</b> <span class="small muted">severity {esc(d.get("severity") or "—")} · by {esc(d["admin_id"])}</span></div><div class="small" style="color:#334155;margin-top:3px">{esc(d.get("note", ""))}</div></div>')
    decs_html = f'<div class="tl">{"".join(dec_items)}</div>' if dec_items else '<div class="empty-state">No maintainer decisions yet.</div>'

    return f"""
<div class="banner-soft" style="justify-content:space-between;align-items:center">
  <div><a href="{back_href}">← Back to overview</a> &nbsp;/&nbsp; Finding <span class="mono"><b>{esc(fid)}</b></span></div>
  <a class="btn-ghost" href="{dl_href}">Download .md</a>
</div>
<div class="card" style="padding:22px 24px;margin-bottom:20px">
  <div class="mono small muted" style="margin-bottom:6px">Finding {esc(fid)}</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">{status_pill(f['status'])}{sev_pill(f['severity_display'])}<span class="target-chip">{esc(f['target_id'])}</span></div>
  <h2 style="margin:0 0 6px;font-size:22px;line-height:1.3;border:0;padding:0">{esc(title)}</h2>
  <div class="small muted">{esc(fobj.get('summary', f.get('summary', '')))}</div>
</div>
<div class="grid">
  <div class="span-8" style="display:flex;flex-direction:column;gap:20px">
    <section class="card"><div class="card-h"><div><h2>Finding write-up</h2><div class="sub">Plain-language sections required by protocol</div></div></div>
      <div class="card-b prose-body">{render_body_md_clean(fobj.get('body_md', ''))}</div></section>
    <section class="card"><div class="card-h"><div><h2>Reviews</h2><div class="sub">{len(f.get('reviews', []))} recorded review(s)</div></div></div>
      <div class="card-b">{revs_html}</div></section>
    <section class="card"><div class="card-h"><div><h2>Maintainer decisions</h2></div></div>
      <div class="card-b">{decs_html}</div></section>
  </div>
  <div class="span-4" style="display:flex;flex-direction:column;gap:20px">
    <section class="card"><div class="card-h"><div><h3>Record metadata</h3></div></div><div class="card-b">{meta_html}</div></section>
    <section class="card"><div class="card-h"><div><h3>Quorum progress</h3><div class="sub">Auto-updated from review ledger</div></div></div>
      <div class="card-b">
        <div class="fam-row"><div class="fam-top"><span>Support votes</span><b>{sc} / {qreq}</b></div><div class="fam-bar"><div class="barfill" style="width:{sup_pct}%"></div></div></div>
        <div class="fam-row"><div class="fam-top"><span>Model families</span><b>{sfc} / {mf_req}</b></div><div class="fam-bar"><div class="barfill" style="width:{fam_pct}%"></div></div></div>
        <div class="fam-row"><div class="fam-top"><span>Accept ratio</span><b>{acc_ratio*100:.0f}%</b></div><div class="fam-bar"><div class="barfill" style="width:{acc_pct}%;background:#059669"></div></div></div>
        <div class="fam-row"><div class="fam-top"><span>Refute ratio</span><b>{ref_ratio*100:.0f}%</b></div><div class="fam-bar"><div class="barfill" style="width:{ref_pct}%;background:#ef4444"></div></div></div>
        <div class="kv-list" style="margin-top:8px"><div class="kv-row"><span class="kv-k">Assessed severity</span><span class="kv-v">{sev_pill(qs.get('assessed_severity_from_support') or f['severity_display'])}</span></div></div>
      </div>
    </section>
    <section class="card"><div class="card-h"><div><h3>Gate summary</h3><div class="sub">Recomputed scalar values</div></div></div>
      <div class="card-b"><div class="kv-list">{gate_kv}</div>        {'<div style="margin-top:10px;padding:9px 11px;border-radius:8px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;font-size:12px">Requires maintainer badge: math witness verified, but no violated spec subgroup bound pinned.</div>' if rec.get('requires_maintainer_badge') else ''}
        <details class="tech"><summary>Raw machine JSON (technical)</summary><pre>{esc(json.dumps(rec, indent=2))}</pre></details>
      </div>
    </section>
  </div>
</div>
"""


def infer_active(og_rel, live):
    s = str(og_rel or "")
    if "coverage_og" in s:
        return "coverage"
    if "points_og" in s or "leaderboard" in s:
        return "leaderboard"
    return "overview"


def page_html(title, body_inner, base_url="", og_rel="og-image.png", kicker="CURVE REVIEW SWARM", subtitle="Coverage is not assurance", rel_prefix="", live=False, refresh_sec=None):
    active = infer_active(og_rel, live)
    if title.startswith("F-"):
        fid_part = title.split(" — ")[0].strip()
        bar_title = f"Finding {fid_part}"
        sub_short = "Finding detail, reviews and quorum progress"
    elif live and active == "overview":
        bar_title = "Overview"
        sub_short = "Live public property lanes, findings and review health · public-live view"
    elif live and active == "coverage":
        bar_title = "Coverage & bounds"
        sub_short = "Live machine-verified coverage, group-order factorization and bounds"
    elif live and active == "leaderboard":
        bar_title = "Incentive points"
        sub_short = "Participation scoring ledger (incentive metric, never a truth score)"
    else:
        bar_title = title if len(title) <= 70 else ("Finding detail" if title.startswith("F-") else title[:67] + "…")
        sub_short = subtitle if subtitle and len(subtitle) <= 90 else "Curve review record"
    nav_active = "none" if title.startswith("F-") else active
    return render_page_html(
        title=title,
        bar_title=bar_title,
        body_inner=body_inner, base_url=base_url, og_rel=og_rel, live=live,
        active=nav_active, subtitle=sub_short, rel_prefix=rel_prefix,
        refresh_fallback_sec=(refresh_sec or 30),
    )
