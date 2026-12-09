// Runs before the first paint; app.js is a module and runs too late for that. Applies the saved theme, and
// opens a shared link on its loading screen instead of the start page.
const savedTheme = localStorage.getItem("oipl-theme");
if (savedTheme) {
	document.documentElement.dataset.theme = savedTheme;
}
if (new URLSearchParams(window.location.hash.slice(1)).get("s")) {
	document.documentElement.toggleAttribute("data-loading", true);
}
