(function () {
  "use strict";

  function ready(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  }

  ready(function () {
    var body = document.body;

    document.querySelectorAll("[data-nav-toggle]").forEach(function (button) {
      button.addEventListener("click", function () {
        body.classList.toggle("nav-open");
      });
    });

    document.querySelectorAll(".nav-item").forEach(function (link) {
      link.addEventListener("click", function () {
        body.classList.remove("nav-open");
      });
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        body.classList.remove("nav-open");
      }
    });

    var scheduleSelect = document.querySelector("[data-schedule-select]");
    var weeklyPanel = document.querySelector('[data-schedule-panel="weekly"]');
    if (scheduleSelect && weeklyPanel) {
      var updateSchedule = function () {
        weeklyPanel.classList.toggle("is-hidden", scheduleSelect.value !== "weekly");
      };
      scheduleSelect.addEventListener("change", updateSchedule);
      updateSchedule();
    }

    var authRadios = document.querySelectorAll("[data-auth-radio]");
    var authPanels = document.querySelectorAll("[data-auth-panel]");
    if (authRadios.length && authPanels.length) {
      var updateAuth = function () {
        var selected = document.querySelector("[data-auth-radio]:checked");
        var value = selected ? selected.value : "key";
        authPanels.forEach(function (panel) {
          panel.classList.toggle("is-hidden", panel.getAttribute("data-auth-panel") !== value);
        });
      };
      authRadios.forEach(function (radio) {
        radio.addEventListener("change", updateAuth);
      });
      updateAuth();
    }

    document.addEventListener("submit", function (event) {
      var form = event.target;
      if (!(form instanceof HTMLFormElement)) {
        return;
      }
      var submitter = event.submitter;
      var message = (submitter && submitter.getAttribute("data-confirm")) || form.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });

    document.querySelectorAll("[data-copy-target], [data-copy-text]").forEach(function (button) {
      button.addEventListener("click", function () {
        var directText = button.getAttribute("data-copy-text");
        var selector = button.getAttribute("data-copy-target");
        var target = selector ? document.querySelector(selector) : null;
        if (directText === null && !target) {
          return;
        }
        var text = directText !== null
          ? directText
          : ("value" in target ? target.value : target.textContent);
        var original = button.textContent;
        var showResult = function (ok) {
          button.textContent = ok ? "已复制" : "复制失败";
          window.setTimeout(function () {
            button.textContent = original;
          }, 1800);
        };
        var legacyCopy = function (value) {
          var area = document.createElement("textarea");
          area.value = value;
          area.setAttribute("readonly", "readonly");
          area.className = "clipboard-helper";
          document.body.appendChild(area);
          area.select();
          area.setSelectionRange(0, area.value.length);
          var ok = false;
          try {
            ok = document.execCommand("copy");
          } catch (error) {
            ok = false;
          }
          document.body.removeChild(area);
          return ok;
        };
        var copied = legacyCopy(text);
        showResult(copied);
        if (!copied && navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(function () {
            showResult(true);
          }).catch(function () {
            showResult(false);
          });
        }
      });
    });

    var autoRefresh = document.querySelector("main[data-auto-refresh]");
    if (autoRefresh) {
      var delay = parseInt(autoRefresh.getAttribute("data-auto-refresh"), 10) || 5000;
      window.setTimeout(function () {
        if (document.visibilityState === "visible") {
          window.location.reload();
        }
      }, delay);
    }
  });
})();
