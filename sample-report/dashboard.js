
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
