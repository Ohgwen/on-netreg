// Device detail page: polls /devices/{id}/history every few seconds and
// updates the IP addresses and History table in place, so address changes
// made by the sync engine show up without a manual reload.
(function () {
  "use strict";

  var head = document.querySelector("[data-device-id]");
  var historyBody = document.getElementById("device-history-body");
  if (!head || !historyBody) return;
  var id = head.getAttribute("data-device-id");
  var ipCell = document.getElementById("device-ip");
  var ipv6Cell = document.getElementById("device-ipv6");

  function cell(content) {
    var td = document.createElement("td");
    if (content instanceof Node) {
      td.appendChild(content);
    } else {
      td.textContent = content == null ? "" : String(content);
    }
    return td;
  }

  function badge(cls, text) {
    var span = document.createElement("span");
    span.className = "badge " + cls;
    span.textContent = text;
    return span;
  }

  function renderHistory(events) {
    historyBody.textContent = "";
    if (!events || !events.length) {
      var empty = document.createElement("tr");
      empty.appendChild(cell("No history for this device yet."));
      empty.firstChild.colSpan = 5;
      empty.firstChild.className = "empty";
      historyBody.appendChild(empty);
      return;
    }
    events.forEach(function (e) {
      var tr = document.createElement("tr");
      if (!e.success) tr.className = "error";
      tr.appendChild(cell(e.created_at_display));
      tr.appendChild(cell(e.actor));
      tr.appendChild(cell(e.action));
      tr.appendChild(cell(e.success ? badge("badge-ok", "ok") : badge("badge-error", "error")));
      tr.appendChild(cell(e.detail));
      historyBody.appendChild(tr);
    });
  }

  function renderIp(cellEl, value) {
    if (!cellEl) return;
    cellEl.textContent = "";
    if (value) {
      cellEl.textContent = value;
    } else {
      cellEl.appendChild(badge("badge-muted", "none seen"));
    }
  }

  function poll() {
    if (document.hidden) return;
    fetch("/devices/" + encodeURIComponent(id) + "/history", { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data) return;
        if (ipCell) ipCell.textContent = data.ip_address || "";
        renderIp(ipv6Cell, data.ipv6_address);
        renderHistory(data.events);
      })
      .catch(function () {});
  }

  window.setInterval(poll, 5000);
})();
