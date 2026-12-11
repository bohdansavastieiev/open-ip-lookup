// Applies the saved theme before the first paint; app.js is a module and runs too late for that.
try {
	const savedTheme = localStorage.getItem("oipl-theme");
	if (savedTheme) {
		document.documentElement.dataset.theme = savedTheme;
	}
} catch {
	// Use the system theme if browser settings block storage.
}
