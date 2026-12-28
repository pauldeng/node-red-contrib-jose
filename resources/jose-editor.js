/* global window, document, $, RED, MutationObserver */
// Shared code of the jose node dialogs. Every node HTML file loads it, so loading it again must be harmless.
window.JoseEditor = (function () {
  const YEAR = 31536000;
  const WIDTH = "calc(100% - 140px)";
  const PATH = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/;
  const PATH_FIELDS = ["tokenTo", "claimsTo", "headerTo"];

  // The open control wins over the saved value: the two differ until the user saves.
  const live = (node, prop, fallback, prefix = "node-input") => {
    const input = $(`#${prefix}-${prop}`);
    return input.length ? input.val() : (node[prop] ?? fallback);
  };
  const isInt = (v, min, max) =>
    (typeof v === "number" || typeof v === "string") &&
    String(v).trim() !== "" &&
    Number.isSafeInteger(Number(v)) &&
    Number(v) >= min &&
    Number(v) <= max;
  // Node-RED shows a returned string as the reason, but only for validators that declare two parameters.
  const check = (ok, opt, reason) => ok || (opt ? reason : false);
  const isPath = (v) => typeof v === "string" && PATH.test(v) && !v.split(".").includes("__proto__");

  const validators = {
    ttlSeconds: function (v, opt) {
      const inactive = v === undefined || live(this, "expiryMode", "ttl") !== "ttl";
      return check(inactive || isInt(v, 1, YEAR), opt, `Enter 1 to ${YEAR} seconds`);
    },
    expiresAt: function (v, opt) {
      const inactive = live(this, "expiryMode", "ttl") !== "absolute";
      return check(inactive || isInt(v, 0, Number.MAX_SAFE_INTEGER), opt, "Enter a Unix time in seconds");
    },
    notBeforeSeconds: function (v, opt) {
      const inactive = v === undefined || live(this, "notBeforeMode", "preserve") !== "offset";
      return check(inactive || isInt(v, -YEAR, YEAR), opt, `Enter -${YEAR} to ${YEAR} seconds`);
    },
    notBeforeAt: function (v, opt) {
      const inactive = live(this, "notBeforeMode", "preserve") !== "absolute";
      return check(inactive || isInt(v, 0, Number.MAX_SAFE_INTEGER), opt, "Enter a Unix time in seconds");
    },
    outputPath: function (v, opt) {
      return check(v === undefined || isPath(v), opt, "Enter a message property path, without __proto__");
    },
    headerTo: function (v, opt) {
      if (v === undefined || v === "") return true;
      if (!isPath(v)) return check(false, opt, "Enter a message property path, without __proto__");
      const claimsTo = live(this, "claimsTo", "payload");
      if (typeof claimsTo !== "string") return check(false, opt, "Set Claims to first");
      const a = claimsTo.replace(/^msg\./, "").split(".");
      const b = v.replace(/^msg\./, "").split(".");
      const apart = a.slice(0, b.length).some((part, i) => part !== b[i]);
      return check(apart, opt, "Overlaps Claims to");
    },
    list: function (v, opt) {
      const ok =
        v === undefined || (typeof v === "string" && (v.trim() === "" || v.split(",").some((part) => part.trim())));
      return check(ok, opt, "Enter at least one value, or leave blank");
    },
    clockTolerance: function (v, opt) {
      return check(v === undefined || v === "" || isInt(v, 0, 300), opt, "Enter 0 to 300 seconds");
    },
    maxTokenAge: function (v, opt) {
      const ok = v === undefined || v === "" || isInt(v, 1, Number.MAX_SAFE_INTEGER);
      return check(ok, opt, "Enter 1 or more whole seconds, or leave blank");
    },
  };

  // A saved node may omit a property: show the runtime default, not a blank control that saving would persist.
  function backfill(node, prefix = "node-input") {
    for (const [name, { value, type }] of Object.entries(node._def.defaults)) {
      if (type || node[name] !== undefined) continue;
      const input = $(`#${prefix}-${name}`);
      if (typeof value === "boolean") input.prop("checked", value);
      else input.val(value);
    }
  }

  function typedInput(name, types) {
    $(`#node-input-${name}`)
      .css("width", WIDTH) // TypedInput reads its width from the inline style
      .typedInput({ default: types[0], typeField: `#node-input-${name}Type`, types });
  }

  function tabs(node) {
    const content = $("#jose-tabs-content");
    const links = () => $("#jose-tabs a");
    const widget = RED.tabs.create({
      id: "jose-tabs",
      onchange: (tab) => {
        content.children().hide();
        $(`#${tab.id}`).show();
        links().each(function () {
          $(this).attr("aria-selected", String($(this).attr("href") === `#${tab.id}`));
        });
      },
    });
    widget.addTab({ id: "jose-tab-general", label: "General" });
    widget.addTab({ id: "jose-tab-advanced", label: "Advanced" });
    $("#jose-tabs").attr("role", "tablist");
    links().attr({ role: "tab", "aria-selected": "false" }).first().attr("aria-selected", "true");
    // RED.tabs switches on mouseup only.
    $("#jose-tabs").on("keydown", "a", function (event) {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      widget.activateTab($(this).attr("href").slice(1));
    });
    widget.activateTab("jose-tab-general");

    // Node-RED marks invalid inputs; repeat the mark on the tab that holds one. Hidden rows do not count.
    const mark = () => {
      content.children().each(function () {
        const bad = $(this)
          .find(".input-error")
          .toArray()
          .some((el) => $(el).closest(".form-row").css("display") !== "none");
        $(`#jose-tabs a[href='#${this.id}']`)
          .toggleClass("jose-tab-error", bad)
          .attr("title", bad ? "This tab has an invalid field" : null);
      });
      // Node-RED puts the reason on the input that TypedInput hides: repeat it on the widget.
      for (const name of PATH_FIELDS) {
        const input = $(`#node-input-${name}`);
        if (!input.length) continue;
        const reason = node._def.defaults[name].validate.call(node, input.val(), {});
        const silent = typeof reason === "string" && RED.utils.validatePropertyExpression(input.val());
        input.next(".red-ui-typedInput-container").attr("title", silent ? reason : null);
      }
    };
    new MutationObserver(mark).observe(content[0], {
      subtree: true,
      attributes: true,
      attributeFilter: ["class", "style"],
    });
    mark();
  }

  function prepareProducer(node) {
    backfill(node);
    typedInput("claims", ["msg", "flow", "global", "json", "jsonata"]);
    typedInput("tokenTo", ["msg"]);
    for (const name of ["issuer", "subject", "kid"]) typedInput(name, ["str", "msg", "flow", "global", "env"]);
    typedInput("audience", ["str", "json", "msg", "flow", "global", "env"]);
    typedInput("jti", [
      "str",
      { value: "uuid", label: "random UUID", hasValue: false },
      "msg",
      "flow",
      "global",
      "env",
    ]);
    const show = () => {
      for (const [attr, mode] of [
        ["data-expiry", "expiryMode"],
        ["data-nbf", "notBeforeMode"],
      ]) {
        const selected = $(`#node-input-${mode}`).val();
        $(`.jose-dialog [${attr}]`).each(function () {
          $(this).toggle($(this).attr(attr) === selected);
        });
      }
    };
    $("#node-input-expiryMode, #node-input-notBeforeMode").on("change", show);
    show();
    tabs(node);
  }

  function prepareConsumer(node) {
    backfill(node);
    typedInput("tokenFrom", ["msg", "flow", "global", "jsonata"]);
    typedInput("claimsTo", ["msg"]);
    typedInput("headerTo", ["msg"]);
    tabs(node);
  }

  if (!document.getElementById("jose-editor-style"))
    $("<style id='jose-editor-style'>")
      .text(
        `.jose-dialog .form-row { margin-bottom: 10px; } /* the General tabs fit an 800x600 window */
.jose-dialog .form-row label { width: 130px; white-space: nowrap; }
.jose-dialog .form-row > input:not([type="checkbox"]),
.jose-dialog .form-row > select,
.jose-dialog .form-row > textarea,
.jose-dialog .form-row > div { width: ${WIDTH} !important; }
.jose-dialog .jose-unit { display: inline-flex; align-items: center; gap: 8px; }
.jose-dialog .jose-unit input { flex: none; width: 130px; }
#jose-tabs a.jose-tab-error::after { content: "\\25CF"; margin-left: 6px; color: var(--red-ui-text-color-error); }`,
      )
      .appendTo("head");

  return { ...validators, live, isInt, check, backfill, prepareProducer, prepareConsumer };
})();
