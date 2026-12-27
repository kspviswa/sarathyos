// The app passes the reason in the address: "#stopped=<why>", or nothing while starting.
function show() {
  const stopped = window.location.hash.startsWith("#stopped");
  document.getElementById("title").textContent = stopped ? "The client is stopped" : "Starting…";
  document.getElementById("reason").textContent = stopped
    ? decodeURIComponent(window.location.hash.slice("#stopped=".length)) || "Nothing can use this Mac until you start it."
    : "";
  document.getElementById("start").hidden = !stopped;
}
window.addEventListener("hashchange", show);
show();
