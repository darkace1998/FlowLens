/**
 * FlowLens - Client-side table sorting for tables with the 'sortable' class.
 *
 * Every cell is converted to a sort key based on its content, so columns need no
 * type annotations. Click a header to sort; click again to reverse.
 */
(function() {
  'use strict';

  var DECIMAL = { '': 1, K: 1e3, M: 1e6, B: 1e9, G: 1e9, T: 1e12, P: 1e15, E: 1e18 };
  var BINARY = { '': 1, K: 1024, M: Math.pow(1024, 2), G: Math.pow(1024, 3), T: Math.pow(1024, 4), P: Math.pow(1024, 5), E: Math.pow(1024, 6) };
  var SECONDS = { ns: 1e-9, 'µs': 1e-6, 'μs': 1e-6, us: 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600, d: 86400 };
  var NUMBER = '([\\d,]*\\.?\\d+)';
  var DURATION = /([\d.]+)\s*(ns|µs|μs|us|ms|[smhd])/g;
  var DURATION_ONLY = /^(?:[\d.]+\s*(?:ns|µs|μs|us|ms|[smhd])\s*)+(?:ago)?$/;

  function toNumber(s) { return parseFloat(s.replace(/,/g, '')); }

  // IPv4 and IPv6 addresses become fixed-width hex strings, which sort correctly.
  function ipKey(s) {
    var m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (m) {
      return '4' + m.slice(1).map(function(o) { return ('00' + o).slice(-3); }).join('');
    }
    if (!/^[0-9a-f:]+$/i.test(s) || s.split(':').length < 3 || /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(s)) return null;
    var halves = s.toLowerCase().split('::');
    var head = halves[0] ? halves[0].split(':') : [];
    var tail = halves[1] ? halves[1].split(':') : [];
    while (halves.length > 1 && head.length + tail.length < 8) head.push('0');
    return '6' + head.concat(tail).map(function(h) { return ('000' + h).slice(-4); }).join('');
  }

  // sortKey returns null for empty cells, a number, or a string.
  function sortKey(text) {
    var s = text.trim(), m;
    if (s === '' || s === '—' || s === '-') return null;

    var ip = ipKey(s);
    if (ip) return ip;
    // Dates in YYYY-MM-DD hh:mm:ss form and clock times sort as text.
    if (/^\d{4}-\d{2}-\d{2}/.test(s) || /^\d{2}:\d{2}/.test(s)) return s;

    if (DURATION_ONLY.test(s)) {
      var total = 0;
      DURATION.lastIndex = 0;
      while ((m = DURATION.exec(s))) total += parseFloat(m[1]) * SECONDS[m[2]];
      return total;
    }
    if ((m = s.match(new RegExp('^' + NUMBER + '\\s*([KMGTPE]?)(?:bps|pps)$', 'i')))) return toNumber(m[1]) * DECIMAL[m[2].toUpperCase()];
    // Byte sizes have a space before the unit ("1.5 GB"), counts do not ("1.5B").
    if ((m = s.match(new RegExp('^' + NUMBER + '\\s+([KMGTPE]?)i?B$')))) return toNumber(m[1]) * BINARY[m[2]];
    if ((m = s.match(new RegExp('^' + NUMBER + '([KMBGTPE]?)$')))) return toNumber(m[1]) * DECIMAL[m[2]];
    // "12.5%", "3 (2 flows)" and similar: the leading number decides.
    if ((m = s.match(new RegExp('^' + NUMBER + '(?=%|\\s|$)')))) return toNumber(m[1]);
    if ((m = s.match(/^AS(\d+)$/))) return parseFloat(m[1]);
    return s;
  }

  // compareKeys orders numbers before text.
  function compareKeys(a, b) {
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    if (typeof a === 'number') return -1;
    if (typeof b === 'number') return 1;
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  }

  function applySort(header, columnIndex, direction) {
    var table = header.closest('table');
    var tbody = table && table.querySelector('tbody');
    if (!tbody) return;

    var rows = Array.from(tbody.rows).map(function(row) {
      var cell = row.cells[columnIndex];
      return { row: row, key: cell ? sortKey(cell.textContent) : null };
    });
    rows.sort(function(a, b) {
      // Empty cells stay at the bottom in both directions.
      if (a.key === null || b.key === null) return (a.key === null) - (b.key === null);
      var result = compareKeys(a.key, b.key);
      return direction === 'asc' ? result : -result;
    });
    rows.forEach(function(r) { tbody.appendChild(r.row); });

    table.querySelectorAll('thead th').forEach(function(h) {
      h.removeAttribute('data-sort-dir');
      h.removeAttribute('aria-sort');
      var old = h.querySelector('.sort-indicator');
      if (old) old.remove();
    });
    header.setAttribute('data-sort-dir', direction);
    header.setAttribute('aria-sort', direction === 'asc' ? 'ascending' : 'descending');
    var indicator = document.createElement('span');
    indicator.className = 'sort-indicator';
    indicator.setAttribute('aria-hidden', 'true');
    indicator.textContent = direction === 'asc' ? '▲' : '▼';
    header.appendChild(indicator);
  }

  // Each table remembers one column per page, e.g. "3:desc".
  function storageKey(tableIndex) {
    return 'flowlens-sort:' + location.pathname + ':' + tableIndex;
  }

  function sortTable(header, columnIndex) {
    var direction = header.getAttribute('data-sort-dir') === 'asc' ? 'desc' : 'asc';
    applySort(header, columnIndex, direction);
    var tableIndex = Array.from(document.querySelectorAll('table.sortable')).indexOf(header.closest('table'));
    try {
      localStorage.setItem(storageKey(tableIndex), columnIndex + ':' + direction);
    } catch (e) { /* storage unavailable */ }
  }

  function initSortableTables() {
    document.querySelectorAll('table.sortable').forEach(function(table, tableIndex) {
      var headers = table.querySelectorAll('thead th');
      headers.forEach(function(header, index) {
        header.tabIndex = 0;
        header.addEventListener('click', function(e) {
          if (e.target.tagName !== 'A') sortTable(header, index);
        });
        header.addEventListener('keydown', function(e) {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            sortTable(header, index);
          }
        });
      });

      var saved = null;
      try {
        saved = localStorage.getItem(storageKey(tableIndex));
      } catch (e) { /* storage unavailable */ }
      var m = saved && saved.match(/^(\d+):(asc|desc)$/);
      if (m && headers[m[1]]) applySort(headers[m[1]], Number(m[1]), m[2]);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initSortableTables);
  } else {
    initSortableTables();
  }
})();
