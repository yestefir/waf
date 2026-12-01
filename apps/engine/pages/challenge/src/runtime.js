var WafChallengeRuntime = (function () {
  "use strict";

  function el(id) {
    return document.getElementById(id);
  }

  function createStore(initialState, onChange) {
    var state = Object.assign({}, initialState);
    return {
      get: function () {
        return state;
      },
      set: function (patch) {
        state = Object.assign({}, state, patch);
        if (typeof onChange === "function") {
          onChange(state);
        }
      }
    };
  }

  function setText(id, text) {
    var node = typeof id === "string" ? el(id) : id;
    if (node) {
      node.textContent = text || "";
    }
  }

  function setProgress(pct) {
    var p = el("progress");
    if (p) {
      p.style.width = Math.max(0, Math.min(100, pct)) + "%";
    }
  }

  function setSpinner(visible) {
    var sp = el("spinner");
    if (sp) {
      sp.style.display = visible ? "inline-block" : "none";
    }
  }

  function setRetry(visible, disabled, text) {
    var btn = el("retry");
    if (!btn) return;
    btn.hidden = !visible;
    btn.disabled = !!disabled;
    if (text) {
      btn.textContent = text;
    }
  }

  return {
    el: el,
    createStore: createStore,
    setText: setText,
    setProgress: setProgress,
    setSpinner: setSpinner,
    setRetry: setRetry
  };
})();
