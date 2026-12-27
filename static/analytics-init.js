window.va = window.va || function () {
  (window.vaq = window.vaq || []).push(arguments);
};

window.va("beforeSend", function (event) {
  try {
    var parsed = new URL(event.url, window.location.origin);
    parsed.search = "";
    parsed.hash = "";
    return Object.assign({}, event, { url: parsed.toString() });
  } catch (_err) {
    return null;
  }
});
