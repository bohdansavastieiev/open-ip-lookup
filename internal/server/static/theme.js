// Set the theme and the shared lookup loading screen before the first paint.
try {
	const savedTheme = localStorage.getItem("oipl-theme");
	if (savedTheme) {
		document.documentElement.dataset.theme = savedTheme;
	}
} catch {
	// Use the system theme if browser settings block storage.
}
if (new URLSearchParams(window.location.hash.slice(1)).get("s")) {
	document.documentElement.toggleAttribute("data-loading", true);
}
