import { findIPs } from "./ipinput.js";

const MAX_IPS = 500;
const THEME_KEY = "oipl-theme";
const OVERVIEW_KEY = "oipl-overview";
const OVERVIEW_HEIGHT_KEY = "oipl-overview-h";
const OVERVIEW_GEO_KEY = "oipl-overview-geo";
// Saved only after the person turns Recent lookups on; turning it off deletes the key.
const RECENT_KEY = "oipl-recent";
const RECENT_LIMIT = 20;
const RECENT_PREVIEW = 5;
const RECENT_MAX_AGE = 30 * 24 * 60 * 60 * 1000;
// A paste with more IP text than this is not saved, so the list stays small.
const RECENT_MAX_CHARS = 64 * 1024;
// Lookups that Back and Forward can return to. They live in this page's memory only.
const VISITED_LIMIT = 20;
const DESKTOP_QUERY = "(width >= 1180px) and (height >= 620px)";
// Highlighting a huge paste would slow down typing; the readout still counts every IP.
const MAX_HIGHLIGHT_CHARS = 200_000;
const MAX_HIGHLIGHTS = 5_000;
const CONTEXT_PREVIEW = 4;
const ROUTABLE = "Routable";
const UNALLOCATED = "Unallocated";
const NO_FLAGS = "No flags";
const ANY_FLAG = "__flagged";
const GEO_SEP = "\u0000";
const TIP_DELAY = 350;
// The tooltip slides in from its anchor by a few pixels.
const TIP_SHIFT = { right: "-4px 0", left: "4px 0", below: "0 -4px", above: "0 4px" };
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

// Every tag a row can carry, from most to least severe, with the style of its label and what it means.
const TAGS = new Map([
	["OFAC", {
		fam: "sanctions",
		about: "In a place under full US sanctions, which ban almost all business with it: Cuba, Iran, "
			+ "North Korea, Crimea, or the parts of Ukraine's Donetsk and Luhansk regions held by Russia "
			+ "since 2014. This includes internet providers based there, even when their addresses appear "
			+ "to be in Russia.",
	}],
	["Sanctioned Country", {
		fam: "sanctions",
		about: "In a country under partial US sanctions: Russia, Belarus, Venezuela, or Myanmar. These "
			+ "sanctions target specific companies, people, and industries, not all business.",
	}],
	["Possible OFAC", {
		fam: "sanctions", tier: "possible",
		about: "May be in a place under full US sanctions or in another part of Ukraine occupied by Russia, "
			+ "but the data cannot confirm it. Location data has no front line, so this covers most of "
			+ "Ukraine's Donetsk, Luhansk, Zaporizhzhia, and Kherson regions. It also covers internet "
			+ "providers in occupied southern Ukraine and addresses registered in Cuba, Iran, or North "
			+ "Korea but located elsewhere.",
	}],
	["High Risk", {
		fam: "risk",
		about: "Listed as recently used for attacks, such as guessing passwords or probing servers for weak "
			+ "spots, or as part of a network block known to be hijacked or run for spam. The list records "
			+ "reports, not proof about who uses the address now.",
	}],
	["VPN", {
		fam: "anon",
		about: "Belongs to a VPN, a service people use to hide their real address and location. The real "
			+ "visitor is someone else, possibly in another country, and many people may share this "
			+ "address.",
	}],
	["Proxy", {
		fam: "anon",
		about: "A computer or device that forwards someone else's traffic, so websites see its address "
			+ "instead of the sender's. In the last 7 days it worked as a public proxy that anyone can "
			+ "use, or it is in an address block that bots send traffic through. The real sender is "
			+ "someone else, often a bot.",
	}],
	["Tor Exit", {
		fam: "anon",
		about: "Tor is a free network that hides who is browsing. This address is where Tor traffic comes "
			+ "out to websites, so the real visitor is hidden and can be anywhere. Many Tor users share "
			+ "it.",
	}],
	["Possible Proxy", {
		fam: "anon", tier: "possible",
		about: "May forward someone else's traffic, so websites see its address instead of the sender's. "
			+ "Possible because the sign is weaker: it last worked as a public proxy 8 to 30 days ago, or "
			+ "only this single address, not its whole block, was recently seen carrying bot traffic.",
	}],
	["Tor Relay", {
		fam: "anon", tier: "possible",
		about: "Part of Tor, a free network that hides who is browsing. This address passes Tor traffic "
			+ "only inside the network and normally does not send Tor users to websites, so a visit from "
			+ "it is usually not a Tor user.",
	}],
	["Scanner", {
		fam: "bots",
		about: "A computer that automatically connects to addresses across the whole internet to see what "
			+ "services they run and which have known weaknesses. Usually run by security companies and "
			+ "researchers.",
	}],
	["Crawler", {
		fam: "bots",
		about: "A program that automatically visits web pages for a search engine, AI service, website "
			+ "ranking tool, or web archive. The service publishes this address as its own, so the visit "
			+ "really comes from it, sometimes because one of its users asked it to fetch a page.",
	}],
	["Datacenter", {
		fam: "dc",
		about: "Belongs to a company that rents out servers, such as a cloud or web hosting provider, not "
			+ "to a home, office, or mobile internet provider. Traffic from here usually comes from "
			+ "software running on a server or from someone routing through it, as with a VPN or proxy.",
	}],
	["Possible Datacenter", {
		fam: "dc", tier: "possible",
		about: "Probably belongs to a company that rents out servers, such as a cloud or web hosting "
			+ "provider, not to a home, office, or mobile internet provider. Possible because only the "
			+ "name of the network's owner suggests it, with words like hosting or cloud.",
	}],
	[NO_FLAGS, {
		fam: "none",
		about: "A public address that is not on any list this tool checks. Home, office, and mobile "
			+ "connections usually look like this, but so can servers and proxies nobody has listed.",
	}],
	["Special Use", {
		fam: "bogon",
		about: "Reserved for technical uses rather than the public internet, such as private home and "
			+ "office networks, a computer talking to itself, or testing. In a log it usually means a "
			+ "device inside the same network, not an outside visitor.",
	}],
	[UNALLOCATED, {
		fam: "bogon",
		about: "Not yet given to any network, so no real device on the internet should use it. In a log it "
			+ "usually means a faked sender address or a misconfigured network.",
	}],
]);
const TAG_ORDER = [...TAGS.keys()];

// Countries and networks are filtered from their overview lists; the rest have a toolbar menu.
const FACETS = [
	{ key: "country", label: "Country", none: "No country", menu: true },
	{ key: "region", label: "Region", none: "No region", menu: true },
	{ key: "city", label: "City", none: "No city", menu: true },
	{ key: "network", label: "Network", none: "No network", menu: true },
	{ key: "family", label: "Version", menu: true },
];
const COLUMNS = [
	{
		key: "ip", label: "Address", col: "c-ip",
		asc: "Address (ascending)", descLabel: "Address (descending)",
	},
	{ key: "seen", label: "Seen", col: "c-seen", desc: true, asc: "Least seen", descLabel: "Most seen" },
	{ key: "country", label: "Country", col: "c-country", asc: "Country (A–Z)", descLabel: "Country (Z–A)" },
	{ key: "region", label: "Region", col: "c-region", asc: "Region (A–Z)", descLabel: "Region (Z–A)" },
	{ key: "city", label: "City", col: "c-city", asc: "City (A–Z)", descLabel: "City (Z–A)" },
	{ key: "network", label: "Network", col: "c-net", asc: "ASN (ascending)", descLabel: "ASN (descending)" },
	{
		key: "flags", label: "Flags", col: "c-flags",
		asc: "Flags (most severe)", descLabel: "Flags (least severe)",
	},
];

const $ = (selector, root = document) => root.querySelector(selector);
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const recentTime = new Intl.DateTimeFormat("en-US", {
	month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
});
const desktop = window.matchMedia(DESKTOP_QUERY);
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

const composer = $("#composer");
const form = $("[data-lookup-form]");
const input = $("[data-lookup-input]");
const backdrop = $("[data-backdrop]");
const readout = $("[data-readout]");
const liveStatus = $("[data-live-status]");
const submitButton = $("[data-submit]");
const clearButton = $("[data-clear]");
const revertButton = $("[data-revert]");
const bar = $(".bar");
const trigger = $("[data-trigger]");
const resultsNode = $("[data-results]");
const chromeNode = $("[data-chrome]");
const overviewStrip = $("#lookup-overview");
const overviewBody = $(".ov-body", overviewStrip);
const overviewResize = $("[data-ov-resize]");
const overviewButton = $("[data-overview]");
const facetsNode = $("[data-facets]");
const showingNode = $("[data-showing]");
const clearAllButton = $("[data-clear-all]");
const filterLine = $("[data-filter-line]");
const searchInput = $("[data-search]");
const searchClear = $("[data-search-clear]");
const sortSelect = $("[data-sort-select]");
const tableWrap = $(".table-wrap");
const table = $("[data-table]");
const headRow = $("[data-head]");
const tbody = $("[data-body]");
const emptyNode = $("[data-empty]");
const inspector = $("[data-inspector]");
const tableScroll = $("[data-table-scroll]");
const recentNode = $("[data-recent]");
const scrim = $("[data-scrim]");
const toast = $("[data-toast]");

const savedGeo = overviewGeoPreferred();
const state = {
	busy: false,
	status: null,
	draft: scanText(""),
	lookup: null,
	rows: [],
	visible: [],
	columns: [],
	batchTags: new Map(),
	orgs: new Map(),
	isos: new Map(),
	filters: emptyFilters(),
	query: "",
	sort: null,
	selected: null,
	inspectorOpen: false,
	inspectorOpener: null,
	flagGroups: [],
	overviewOpen: overviewPreferred(),
	ovHeight: overviewHeightPreferred(),
	ovContentHeight: 0,
	geoRegions: savedGeo.regions,
	geoCities: savedGeo.cities,
	allContexts: false,
	allRecent: false,
	requestId: 0,
	drawerOpen: false,
	menu: null,
	toastTimer: 0,
};
const visited = new Map();
// Share link paths, or the requests creating them, by the looked-up IPs, so the same IPs are shared once,
// also after Back and Forward.
const shareLinks = new Map();
// Pixels of space under the table that hold the page while a shorter row set renders (see holdTable).
let tableHold = 0;

// Popover menus, keyed by name. Facet menus are added per lookup.
const menus = new Map([
	["copy", menuEntry("copy", renderCopyMenu)],
	["share", menuEntry("share", renderShareMenu)],
]);

form.addEventListener("submit", (event) => {
	event.preventDefault();
	void submitLookup();
});
input.addEventListener("input", () => {
	clearStatus();
	updateDraft();
});
function syncBackdropScroll() {
	backdrop.scrollTop = input.scrollTop;
	backdrop.scrollLeft = input.scrollLeft;
}
input.addEventListener("scroll", syncBackdropScroll, { passive: true });
if (window.ResizeObserver) {
	new ResizeObserver(syncBackdropScroll).observe(input);
}
input.addEventListener("keydown", (event) => {
	if (event.key === "Enter" && (event.ctrlKey || event.metaKey) && !event.isComposing) {
		event.preventDefault();
		form.requestSubmit();
	}
});
clearButton.addEventListener("click", () => replaceDraft(""));
revertButton.addEventListener("click", () => replaceDraft(state.lookup.text));
trigger.addEventListener("click", () => setDrawer(!state.drawerOpen));
scrim.addEventListener("click", () => setDrawer(false));
for (const button of document.querySelectorAll("[data-close-drawer]")) {
	button.addEventListener("click", () => setDrawer(false));
}
$("[data-new]").addEventListener("click", goHome);
$("[data-theme-toggle]").addEventListener("click", toggleTheme);
$("[data-clear-filters]").addEventListener("click", clearFilters);
clearAllButton.addEventListener("click", clearFilters);
// A partially visible overview can still be collapsed, even when it is taller than the viewport.
overviewButton.addEventListener("click", () => {
	if (overviewButton.hasAttribute("data-away")) {
		state.overviewOpen = true;
		window.scrollTo({ top: 0, behavior: "smooth" });
	} else {
		state.overviewOpen = !state.overviewOpen;
	}
	savePreference(OVERVIEW_KEY, state.overviewOpen ? null : "closed");
	renderOverviewStrip();
});
initOverviewResize();
new IntersectionObserver(([entry]) => {
	overviewButton.toggleAttribute("data-away", !entry.isIntersecting);
	renderOverviewButton();
}, { rootMargin: `-${bar.offsetHeight}px 0px 0px 0px` }).observe(overviewStrip);
// The table header sticks under the toolbar, so it needs the toolbar's height.
new ResizeObserver(() => {
	const { height } = chromeNode.getBoundingClientRect();
	document.documentElement.style.setProperty("--chrome-h", `${height}px`);
}).observe(chromeNode);
const tip = h("div", { class: "tip", role: "tooltip", id: "tip", hidden: true });
document.body.append(tip);
document.addEventListener("pointerover", (event) => {
	const target = event.target.closest("[data-tip]");
	if (target !== tipTarget) {
		showTip(target, event.pointerType === "touch" ? 0 : TIP_DELAY);
	}
});
document.addEventListener("pointerdown", (event) => {
	if (event.pointerType !== "touch" || !event.target.closest("[data-tip]")) {
		showTip(null);
	}
});
document.addEventListener("focusin", (event) => {
	if (event.target.matches(":focus-visible")) {
		showTip(event.target.closest("[data-tip]"));
	}
});
document.addEventListener("focusout", (event) => {
	if (tipTarget?.contains(event.target)) {
		showTip(null);
	}
});
window.addEventListener("scroll", () => showTip(null), { capture: true, passive: true });
window.addEventListener("scroll", () => {
	if (tableHold > 0 && tableHoldNeeded() <= 0) {
		holdTable(0);
	}
}, { passive: true });
searchInput.addEventListener("input", () => {
	state.query = searchInput.value.trim().toLowerCase();
	searchClear.hidden = searchInput.value === "";
	render();
});
searchInput.addEventListener("keydown", (event) => {
	if (event.key !== "Escape") {
		return;
	}
	event.stopPropagation();
	if (searchInput.value) {
		clearSearch();
	} else {
		searchInput.blur();
	}
});
searchClear.addEventListener("click", () => {
	clearSearch();
	searchInput.focus();
});
sortSelect.addEventListener("change", () => {
	const [key, dir] = sortSelect.value.split(":");
	state.sort = key ? { key, dir } : null;
	render();
});
tbody.addEventListener("click", (event) => {
	const tr = event.target.closest("tr[data-index]");
	// Leave buttons alone, and keep a text selection so cells can be copied.
	if (!tr || event.target.closest("button") || !window.getSelection().isCollapsed) {
		return;
	}
	const index = Number(tr.dataset.index);
	if (state.selected === index && state.inspectorOpen) {
		closeInspector();
	} else {
		select(index);
	}
});
document.addEventListener("pointerdown", (event) => {
	if (state.menu && !menus.get(state.menu).anchor.contains(event.target)) {
		closeMenu();
	}
});
document.addEventListener("keydown", handleKeydown);
// Only a width change moves menus; a height change is often just a touch keyboard opening.
let viewportWidth = window.innerWidth;
window.addEventListener("resize", () => {
	if (window.innerWidth !== viewportWidth) {
		viewportWidth = window.innerWidth;
		closeMenu();
	}
});
// Back and Forward, and a share link pasted into the address bar, all land here.
window.addEventListener("popstate", () => {
	const lookup = visited.get(window.history.state?.visit);
	if (lookup) {
		openVisited(lookup);
	} else if (shareBearer()) {
		void loadSharedLookup(shareBearer());
	} else {
		showHome();
	}
});
// Another tab may turn Recent lookups on or off, clear it, or add to it.
window.addEventListener("storage", (event) => {
	if (event.key === RECENT_KEY || event.key === null) {
		renderRecent();
	}
});

updateDraft();
renderRecent();
void loadClientIP();
if (shareBearer()) {
	void loadSharedLookup(shareBearer());
}

// ---------- Composer ----------

function scanText(text) {
	const found = findIPs(text);
	const ips = found.map((item) => item.ip);
	const unique = new Set(ips.map(canonicalIP));
	return {
		found,
		unique: unique.size,
		v6: [...unique].filter((ip) => ip.includes(":")).length,
		body: new URLSearchParams({ input: ips.join("\n") }).toString(),
	};
}

function updateDraft() {
	state.draft = scanText(input.value);
	renderComposer();
}

function replaceDraft(text) {
	input.value = text;
	clearStatus();
	updateDraft();
	input.focus();
}

function isDirty() {
	return state.lookup === null || input.value !== state.lookup.text;
}

function maxBodyBytes() {
	return Number(form.dataset.maxBodyBytes);
}

function renderComposer() {
	const { found, unique, v6, body } = state.draft;
	const tooLarge = body.length > maxBodyBytes();
	const dirty = isDirty();
	paintBackdrop();
	clearButton.hidden = input.value === "";
	revertButton.hidden = !(state.lookup && dirty);
	submitButton.disabled = state.busy || unique === 0 || tooLarge || !dirty;
	submitButton.textContent = state.busy ? "Looking up…" : "Look up";
	$("[data-trigger-edited]").hidden = !(state.lookup && dirty);

	readout.removeAttribute("data-tone");
	if (state.status) {
		readout.dataset.tone = state.status.tone;
		readout.textContent = state.status.message;
	} else if (input.value.trim() === "") {
		readout.textContent = "";
	} else if (unique === 0) {
		readout.dataset.tone = "error";
		readout.textContent = "No IPv4 or IPv6 addresses found.";
	} else if (tooLarge) {
		readout.dataset.tone = "error";
		readout.textContent = `Too many IPs for one lookup. Limit: ${formatBytes(maxBodyBytes())} of IPs.`;
	} else {
		const mix = [unique - v6 && `${fmt(unique - v6)} IPv4`, v6 && `${fmt(v6)} IPv6`].filter(Boolean);
		readout.replaceChildren(
			h("strong", { text: `${fmt(found.length)} found` }), " · ",
			h("strong", { text: `${fmt(unique)} unique` }), ` (${mix.join(", ")})`,
		);
		if (unique > MAX_IPS) {
			readout.dataset.tone = "warn";
			readout.append(`. Only the first ${MAX_IPS} are looked up.`);
		}
	}
}

function paintBackdrop() {
	const text = input.value;
	const { found } = state.draft;
	if (text.length > MAX_HIGHLIGHT_CHARS || found.length > MAX_HIGHLIGHTS) {
		backdrop.replaceChildren();
		return;
	}
	// IPs from the last lookup keep their colour while the text is edited; only new IPs stay neutral.
	const families = new Map(state.rows.map((row) => [row.ip, row.fam]));
	const nodes = [];
	let at = 0;
	for (const { ip, start, end } of found) {
		const fam = families.get(canonicalIP(ip));
		nodes.push(text.slice(at, start), h("mark", { "data-fam": fam }, text.slice(start, end)));
		at = end;
	}
	backdrop.replaceChildren(...nodes, text.slice(at), "\n");
	syncBackdropScroll();
}

// Only status messages reach screen readers; the readout changes on every keystroke.
function setStatus(message, tone) {
	state.status = { message, tone };
	liveStatus.textContent = message;
	renderComposer();
}

function clearStatus() {
	state.status = null;
	liveStatus.textContent = "";
}

function setBusy(busy) {
	state.busy = busy;
	document.body.toggleAttribute("data-busy", busy);
	form.setAttribute("aria-busy", String(busy));
	renderComposer();
}

function setDrawer(open, focus = open ? input : trigger) {
	state.drawerOpen = open;
	document.body.toggleAttribute("data-drawer", open);
	scrim.hidden = !open;
	trigger.setAttribute("aria-expanded", String(open));
	if (document.body.dataset.phase === "results") {
		focus.focus();
	}
}

// ---------- Lookup and share requests ----------

async function submitLookup() {
	if (submitButton.disabled) {
		return;
	}
	const reqId = ++state.requestId;
	const text = input.value;
	const { body, found } = state.draft;
	setBusy(true);
	try {
		const report = await request(form.action, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
			body,
		});
		if (state.requestId !== reqId) {
			return;
		}
		const lookup = { text, body, report, shared: false };
		window.history.pushState(visit(lookup), "", pagePath());
		saveRecent(ipLines(text, found), report.stats.unique);
		showLookup(lookup);
	} catch (err) {
		if (state.requestId !== reqId) {
			return;
		}
		setStatus(err.message, "error");
	} finally {
		if (state.requestId === reqId) {
			setBusy(false);
		}
	}
}

async function loadSharedLookup(bearer) {
	const reqId = ++state.requestId;
	setLoading(true);
	setBusy(true);
	try {
		const shared = await request("/api/shares/resolve", jsonRequest({ bearer }));
		if (state.requestId !== reqId) {
			return;
		}
		input.value = shared.input;
		updateDraft();
		const { body, found } = state.draft;
		const report = await request(form.action, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
			body,
		});
		if (state.requestId !== reqId) {
			return;
		}
		shareLinks.set(body, `/#s=${encodeURIComponent(bearer)}`);
		const lookup = { text: shared.input, body, report, shared: true };
		window.history.replaceState(visit(lookup), "");
		saveRecent(ipLines(shared.input, found), report.stats.unique, true);
		showLookup(lookup);
	} catch (err) {
		if (state.requestId !== reqId) {
			return;
		}
		setLoading(false);
		// The entry keeps showing whatever was on screen, minus the broken link.
		window.history.replaceState(state.lookup && visit(state.lookup), "", pagePath());
		setStatus(`Shared lookup unavailable. ${err.message}`, "error");
		if (document.body.dataset.phase === "results") {
			setDrawer(true);
		}
	} finally {
		if (state.requestId === reqId) {
			setBusy(false);
		}
	}
}

async function loadClientIP() {
	const node = $("[data-you]");
	try {
		const info = await request("/api/client-ip", { headers: { Accept: "application/json" } });
		const row = toRow(info, 0);
		fill(node,
			h("div", { class: "you-ip" },
				h("span", { class: "mono", text: row.ip }), copyButton(row.ip, "Copy IP")),
			h("p", { class: "insp-meta", text: `${row.family} · ${row.kind}` }),
			flagsSection(row),
			locationSection(row, false),
			networkSection(row, false),
		);
	} catch (err) {
		node.replaceChildren(h("p", { class: "muted", text: `Unavailable. ${err.message}` }));
	}
}

function jsonRequest(payload) {
	return {
		method: "POST",
		headers: { "Content-Type": "application/json", Accept: "application/json" },
		body: JSON.stringify(payload),
	};
}

async function request(url, options) {
	const response = await fetch(url, options);
	if (!response.ok) {
		throw new Error(await responseErrorMessage(response));
	}
	return response.json();
}

async function responseErrorMessage(response) {
	if (response.status === 429) {
		return "Too many requests. Try again in a few minutes.";
	}
	const fallback = `Request failed with status ${response.status}.`;
	if (!response.headers.get("Content-Type")?.includes("application/json")) {
		return fallback;
	}
	const data = await response.json();
	return data.error || fallback;
}

function shareBearer() {
	return new URLSearchParams(window.location.hash.slice(1)).get("s") || "";
}

// The page's address without a share link's fragment.
function pagePath() {
	return `${window.location.pathname}${window.location.search}`;
}

// ---------- Phases ----------

function setPhase(phase) {
	setLoading(false);
	document.body.dataset.phase = phase;
	resultsNode.hidden = phase !== "results";
}

function showLookup(lookup) {
	state.lookup = lookup;
	state.rows = lookup.report.entries.map(toRow);
	state.batchTags = countTags(state.rows);
	state.orgs = new Map(state.rows.map((row) => [row.network, row.org]));
	state.isos = new Map(state.rows.map((row) => [row.country, row.iso]));
	state.filters = emptyFilters();
	state.query = "";
	searchInput.value = "";
	searchClear.hidden = true;
	state.sort = null;
	state.selected = null;
	state.inspectorOpen = false;
	state.inspectorOpener = null;
	state.flagGroups = buildFlagGroups();
	state.ovContentHeight = 0;
	state.allContexts = false;
	clearStatus();
	closeMenu();
	setPhase("results");
	setDrawer(false);
	window.scrollTo(0, 0);
	buildTable();
	buildFacets();
	renderTrigger();
	render();
	renderComposer();
}

// Theme.js turns the loading screen on before the first paint when the page opens a share link.
function setLoading(loading) {
	document.documentElement.toggleAttribute("data-loading", loading);
}

// Each lookup gets its own browser history entry. The entry holds only an id; the lookup, with the pasted
// text, stays in this page's memory, so the browser never writes it to disk. After a reload the entry
// opens the start page.
function visit(lookup) {
	const id = Math.random().toString(36).slice(2);
	visited.set(id, lookup);
	if (visited.size > VISITED_LIMIT) {
		visited.delete(visited.keys().next().value);
	}
	return { visit: id };
}

function openVisited(lookup) {
	state.requestId += 1;
	setBusy(false);
	input.value = lookup.text;
	updateDraft();
	showLookup(lookup);
}

function goHome() {
	window.history.pushState(null, "", pagePath());
	showHome();
}

function showHome() {
	state.requestId += 1;
	setBusy(false);
	state.lookup = null;
	state.rows = [];
	state.visible = [];
	state.selected = null;
	state.inspectorOpen = false;
	state.inspectorOpener = null;
	inspector.removeAttribute("data-open");
	clearStatus();
	closeMenu();
	setDrawer(false);
	setPhase("idle");
	renderRecent();
	replaceDraft("");
}

function renderTrigger() {
	const { report, text, shared } = state.lookup;
	const skipped = report.stats.unique - report.stats.reported;
	const { unique, total } = report.stats;
	$("[data-trigger-stats]").textContent = `${fmt(unique)} unique · ${fmt(total)} found`;
	const snippet = text.split("\n").find((line) => line.trim()).trim();
	$("[data-trigger-snippet]").textContent = snippet.slice(0, 200);
	$("[data-trigger-shared]").hidden = !shared;
	$("[data-trigger-skipped]").hidden = skipped === 0;
	$("[data-trigger-skipped]").textContent = `${fmt(skipped)} skipped`;
}

// ---------- Rows ----------

function toRow(entry, index) {
	const routable = entry.kind === ROUTABLE;
	const flags = routable ? entry.flags.toSorted((a, b) => TAG_ORDER.indexOf(a) - TAG_ORDER.indexOf(b)) : [];
	const tags = routable ? (flags.length > 0 ? flags : [NO_FLAGS]) : [entry.kind];
	const network = entry.asn ? `AS${entry.asn.number}` : "";
	const row = {
		index,
		entry,
		ip: entry.ip,
		v6: entry.isIpv6,
		family: entry.isIpv6 ? "IPv6" : "IPv4",
		kind: entry.kind,
		routable,
		sortKey: ipValue(entry.ip),
		country: entry.geo?.country || "",
		iso: entry.geo?.countryIso || "",
		region: entry.geo?.region || "",
		city: entry.geo?.city || "",
		network,
		asnNumber: entry.asn?.number || 0,
		org: entry.asn?.organization || "",
		flags,
		tags,
		fam: TAGS.get(tags[0]).fam,
		rank: TAG_ORDER.indexOf(tags[0]),
		seen: entry.occurrences,
	};
	row.hay = [
		row.ip, row.country, row.iso, row.region, row.city, network, row.org, ...tags, entry.vpnProvider,
		entry.scanner, entry.crawler, entry.cloud?.provider, entry.specialUse?.name, entry.asn?.domain,
	].filter(Boolean).join("\u0001").toLowerCase();
	return row;
}

function rowByIndex(index) {
	return state.rows.find((row) => row.index === index);
}

function countTags(rows) {
	const counts = new Map();
	for (const row of rows) {
		for (const tag of row.tags) {
			counts.set(tag, (counts.get(tag) || 0) + 1);
		}
	}
	return counts;
}

// ---------- Filtering and sorting ----------

function emptyFilters() {
	return {
		tags: new Set(),
		family: new Set(),
		country: new Set(),
		region: new Set(),
		city: new Set(),
		network: new Set(),
	};
}

function matches(row, except = "") {
	for (const [key, values] of Object.entries(state.filters)) {
		if (key === except || values.size === 0) {
			continue;
		}
		let matched;
		if (key === "tags") {
			matched = (values.has(ANY_FLAG) && row.flags.length > 0)
				|| row.tags.some((tag) => values.has(tag));
		} else if (key === "region" || key === "city") {
			matched = [...values].some((value) => matchesGeo(row, key, value));
		} else {
			matched = values.has(row[key]);
		}
		if (!matched) {
			return false;
		}
	}
	return state.query === "" || row.hay.includes(state.query);
}

function visibleRows() {
	const rows = state.rows.filter((row) => matches(row));
	if (!state.sort) {
		return rows;
	}
	const { key, dir } = state.sort;
	const sign = dir === "asc" ? 1 : -1;
	// Rows without a value stay last in both directions.
	return rows.sort((a, b) => {
		return isEmptyFor(a, key) - isEmptyFor(b, key) || sign * compareRows(a, b, key) || a.index - b.index;
	});
}

function isEmptyFor(row, key) {
	if (key === "network") {
		return row.asnNumber === 0;
	}
	return ["country", "region", "city"].includes(key) && row[key] === "";
}

function compareRows(a, b, key) {
	switch (key) {
	case "ip":
		return a.v6 - b.v6 || (a.sortKey < b.sortKey ? -1 : Number(a.sortKey > b.sortKey));
	case "seen":
		return a.seen - b.seen;
	case "flags":
		return a.rank - b.rank || b.flags.length - a.flags.length;
	case "network":
		return a.asnNumber - b.asnNumber;
	case "country":
		return collator.compare(a.country, b.country) || collator.compare(a.region, b.region)
			|| collator.compare(a.city, b.city);
	case "region":
		return collator.compare(a.region, b.region) || collator.compare(a.country, b.country)
			|| collator.compare(a.city, b.city);
	default:
		return collator.compare(a.city, b.city) || collator.compare(a.region, b.region)
			|| collator.compare(a.country, b.country);
	}
}

function matchesGeo(row, key, value) {
	if (!value.includes(GEO_SEP)) {
		return row[key] === value;
	}
	const parts = value.split(GEO_SEP);
	if (key === "region") {
		return row.country === parts[0] && row.region === parts[1];
	}
	return row.country === parts[0] && (parts[1] === "*" || row.region === parts[1]) && row.city === parts[2];
}

function geoFilterLabel(key, value) {
	if (!value.includes(GEO_SEP)) {
		return value;
	}
	const parts = value.split(GEO_SEP);
	if (key === "region") {
		return `${parts[1]} (${parts[0]})`;
	}
	const [country, region, city] = parts;
	if (!region || region === "*") {
		return `${city} (${country})`;
	}
	const dupRegion = state.rows.some((row) => row.region === region && row.country !== country);
	return dupRegion ? `${city} (${region}, ${country})` : `${city} (${region})`;
}

function geoCoveringFilter(key, filterValue, bareValue, countryWild = "") {
	const values = state.filters[key];
	if (values.has(filterValue)) {
		return filterValue;
	}
	if (countryWild && values.has(countryWild)) {
		return countryWild;
	}
	if (values.has(bareValue)) {
		return bareValue;
	}
	return "";
}

function toggleGeoFilter(key, filterValue, bareValue, countryWild = "") {
	const covered = geoCoveringFilter(key, filterValue, bareValue, countryWild);
	if (covered) {
		state.filters[key].delete(covered);
	} else {
		state.filters[key].add(filterValue);
	}
	render();
}

function toggleFilter(key, value) {
	const values = state.filters[key];
	if (values.has(value)) {
		values.delete(value);
	} else {
		values.add(value);
	}
	render();
}

function clearFilters() {
	state.filters = emptyFilters();
	clearSearch();
}

function clearSearch() {
	searchInput.value = "";
	searchClear.hidden = true;
	state.query = "";
	render();
}

function cycleSort(key) {
	const column = COLUMNS.find((item) => item.key === key);
	const [first, second] = column.desc ? ["desc", "asc"] : ["asc", "desc"];
	if (state.sort?.key !== key) {
		state.sort = { key, dir: first };
	} else if (state.sort.dir === first) {
		state.sort = { key, dir: second };
	} else {
		state.sort = null;
	}
	render();
}

function filtersActive() {
	return state.query !== "" || Object.values(state.filters).some((values) => values.size > 0);
}

// ---------- Rendering ----------

function render() {
	holdTable(window.scrollY + window.innerHeight);
	const anchor = rowByIndex(state.selected)?.tr;
	const anchorTop = anchor?.isConnected ? anchor.getBoundingClientRect().top : null;
	state.visible = visibleRows();
	if (state.selected !== null && !state.visible.some((row) => row.index === state.selected)) {
		state.selected = null;
	}
	renderFacetButtons();
	renderTable();
	renderFilterLine();
	renderOverviewStrip();
	renderInspector();
	settleTable(anchorTop);
	holdTable(Math.max(0, tableHoldNeeded()));
}

// A new row set may be shorter than the page scrolled past. Space under the table holds the page where it
// is, so the browser does not pull it back and move the toolbar. Render sets it to what the page needs;
// scrolling never resizes it, which would fight the browser's scroll, and only drops it once it holds
// nothing, so a short result needs no scrollbar.
function holdTable(height) {
	tableHold = height;
	tableScroll.style.setProperty("--hold", `${height}px`);
}

// At the top the page needs no height of its own, however short the rows are.
function tableHoldNeeded() {
	const content = document.scrollingElement.scrollHeight - tableHold;
	return window.scrollY === 0 ? 0 : window.scrollY + window.innerHeight - content;
}

// A new row set never moves the table itself. A selected row stays where it was on screen; without one
// the rows restart from the first, under a header that has not moved.
function settleTable(anchorTop) {
	const view = document.scrollingElement;
	if (state.selected !== null && anchorTop !== null) {
		view.scrollTop += rowByIndex(state.selected).tr.getBoundingClientRect().top - anchorTop;
	} else {
		const headTop = tableWrap.getBoundingClientRect().top + tableWrap.clientTop;
		view.scrollTop += Math.min(0, headTop - chromeNode.getBoundingClientRect().bottom);
	}
}

// ---------- Table ----------

function buildTable() {
	const showSeen = state.rows.some((row) => row.seen > 1);
	state.columns = COLUMNS.filter((column) => column.key !== "seen" || showSeen);
	table.toggleAttribute("data-seen", showSeen);
	// IPv4 addresses are at most 15 characters; longer ones are IPv6 and need a wider column.
	table.toggleAttribute("data-wide-ip", state.rows.some((row) => row.ip.length > 15));
	$("[data-cols]").replaceChildren(...state.columns.map((column) => h("col", { class: column.col })));
	headRow.replaceChildren(...state.columns.map((column) => h("th", { scope: "col", "data-col": column.key },
		h("button", { class: "sort-btn", type: "button", onclick: () => cycleSort(column.key) },
			column.label, icon("arrow-up")))));
	sortSelect.replaceChildren(
		h("option", { value: "", text: "Input order" }),
		...state.columns.flatMap((column) => {
			const first = column.desc ? ["desc", column.descLabel] : ["asc", column.asc];
			const second = column.desc ? ["asc", column.asc] : ["desc", column.descLabel];
			return [first, second].map(([dir, text]) => h("option", { value: `${column.key}:${dir}`, text }));
		}),
	);
	for (const row of state.rows) {
		row.tr = rowNode(row, showSeen);
	}
}

function rowNode(row, showSeen) {
	const copy = copyButton(row.ip, `Copy ${row.ip}`);
	copy.classList.add("row-copy");
	copy.tabIndex = -1;
	const ip = h("span", { class: "ip", "data-v6": row.v6 }, ipText(row.ip));
	const cells = [h("th", { scope: "row", class: "c-ip-cell" }, ip, copy)];
	if (showSeen) {
		cells.push(h("td", { class: "c-seen-cell" },
			h("span", { class: "seen-n", "data-rep": row.seen > 1, text: `${fmt(row.seen)}×` })));
	}
	if (row.routable) {
		cells.push(countryCell(row), textCell(row.region, "c-region-cell"), textCell(row.city, "c-city-cell"),
			networkCell(row));
	} else {
		cells.push(h("td", { class: "c-net-cell", colspan: "4" },
			h("div", { class: "l1", text: nonRoutableName(row) }),
			row.entry.specialUse ? h("div", { class: "l2 mono", text: row.entry.specialUse.rfc }) : null));
	}
	cells.push(h("td", { class: "c-flags-cell" }, h("span", { class: "lbls" }, row.tags
		.filter((tag) => tag !== NO_FLAGS).map(tagLabel))));
	return h("tr", { "data-index": row.index, "data-fam": row.fam, tabindex: "-1" }, cells);
}

function countryCell(row) {
	if (!row.country) {
		return textCell("", "c-country-cell");
	}
	return h("td", { class: "c-country-cell" },
		h("span", { class: "geo-country" }, countryFlag(row.iso), h("span", { text: row.country })));
}

function textCell(text, className) {
	if (!text) {
		return h("td", { class: className, "data-empty": "" }, h("span", { class: "dash", text: "—" }));
	}
	return h("td", { class: className, text });
}

// Block elements keep copied cells readable across Chromium and Firefox ("Google LLC\nAS15169").
function networkCell(row) {
	if (!row.network) {
		return h("td", { class: "c-net-cell" }, h("span", { class: "dash", text: "—" }));
	}
	const provider = row.entry.cloud?.provider;
	const distinct = provider && !row.org.toLowerCase().includes(provider.toLowerCase());
	return h("td", { class: "c-net-cell", "data-tip": row.org, "data-tip-clip": "" },
		h("div", { class: "l1 net-org", text: row.org || row.network }),
		h("div", { class: "l2" },
			h("span", { class: "mono", text: row.network }),
			distinct ? ` · ${provider}` : null));
}

// IPv6 addresses may wrap after a colon rather than in the middle of a group.
function ipText(ip) {
	return ip.split(":").flatMap((part, index) => (index === 0 ? [part] : [":", h("wbr"), part]));
}

function renderTable() {
	for (const th of headRow.children) {
		const sorted = state.sort?.key === th.dataset.col;
		const direction = state.sort?.dir === "asc" ? "ascending" : "descending";
		th.setAttribute("aria-sort", sorted ? direction : "none");
	}
	sortSelect.value = state.sort ? `${state.sort.key}:${state.sort.dir}` : "";
	tbody.replaceChildren(...state.visible.map((row) => row.tr));
	table.hidden = state.visible.length === 0;
	emptyNode.hidden = state.visible.length > 0;
	updateRowStates();
	// The readout and its reset keep their place in the toolbar while idle, so filtering never rewraps it.
	const idle = !filtersActive();
	showingNode.toggleAttribute("data-idle", idle);
	clearAllButton.toggleAttribute("data-idle", idle);
	const total = state.rows.length;
	fill(showingNode, steadyCount("strong", state.visible.length, total), ` of ${fmt(total)}`);
	paintSearchHits();
}

function updateRowStates() {
	const tabStop = state.visible.find((row) => row.index === state.selected) || state.visible[0];
	for (const row of state.visible) {
		row.tr.tabIndex = row === tabStop ? 0 : -1;
		row.tr.setAttribute("aria-current", String(row.index === state.selected));
	}
}

function paintSearchHits() {
	if (!window.CSS.highlights) {
		return;
	}
	CSS.highlights.delete("search-hit");
	if (!state.query) {
		return;
	}
	const ranges = [];
	for (const row of state.visible) {
		const ipNode = $(".ip", row.tr);
		highlightJoinedText(ipNode, state.query, ranges);
		const walker = document.createTreeWalker(row.tr, NodeFilter.SHOW_TEXT);
		for (let node = walker.nextNode(); node; node = walker.nextNode()) {
			if (ipNode.contains(node)) {
				continue;
			}
			for (const [start, end] of lowerMatchRanges(node.data, state.query)) {
				const range = new Range();
				range.setStart(node, start);
				range.setEnd(node, end);
				ranges.push(range);
			}
		}
	}
	CSS.highlights.set("search-hit", new Highlight(...ranges));
}

// IPv6 spans multiple text nodes separated by <wbr>; join them so cross-colon queries highlight.
function highlightJoinedText(root, query, ranges) {
	const parts = [];
	let raw = "";
	const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
	for (let node = walker.nextNode(); node; node = walker.nextNode()) {
		parts.push({ node, start: raw.length, end: raw.length + node.data.length });
		raw += node.data;
	}
	for (const [start, end] of lowerMatchRanges(raw, query)) {
		const first = parts.find((part) => start < part.end);
		const last = parts.find((part) => end <= part.end);
		const range = new Range();
		range.setStart(first.node, start - first.start);
		range.setEnd(last.node, end - last.start);
		ranges.push(range);
	}
}

// Map case-folded offsets back to raw UTF-16 indices so letters like "İ" never exceed node.data.length.
function lowerMatchRanges(raw, query) {
	const lower = raw.toLowerCase();
	if (!lower.includes(query)) {
		return [];
	}
	const ranges = [];
	if (lower.length === raw.length) {
		for (let at = lower.indexOf(query); at !== -1; at = lower.indexOf(query, at + 1)) {
			ranges.push([at, at + query.length]);
		}
		return ranges;
	}
	const starts = [];
	const ends = [];
	for (let i = 0; i < raw.length; i++) {
		const folded = raw[i].toLowerCase();
		for (let j = 0; j < folded.length; j++) {
			starts.push(i);
			ends.push(i + 1);
		}
	}
	for (let at = lower.indexOf(query); at !== -1; at = lower.indexOf(query, at + 1)) {
		ranges.push([starts[at], ends[at + query.length - 1]]);
	}
	return ranges;
}

// ---------- Facet menus ----------

function buildFacets() {
	for (const facet of FACETS) {
		menus.delete(facet.key);
	}
	const families = new Set(state.rows.map((row) => row.family));
	const anchors = [];
	for (const facet of FACETS.filter((item) => item.menu && (item.key !== "family" || families.size > 1))) {
		const search = h("input", {
			type: "search",
			placeholder: `Find ${facet.label.toLowerCase()}`,
			"aria-label": `Find ${facet.label.toLowerCase()}`,
			oninput: () => renderFacetMenu(facet),
		});
		const pop = h("div", { class: "pop menu", hidden: true },
			h("div", { class: "menu-search" }, search),
			h("div", { class: "menu-list" }),
			h("div", { class: "menu-foot" }, h("span"), h("button", {
				class: "btn btn-quiet",
				type: "button",
				text: "Clear",
				onclick() {
					state.filters[facet.key].clear();
					render();
				},
			})));
		const button = h("button", {
			class: "btn",
			type: "button",
			"aria-expanded": "false",
			onclick: () => toggleMenu(facet.key),
		});
		const anchor = h("div", { class: "menu-anchor" }, button, pop);
		menus.set(facet.key, { anchor, button, pop, render: () => openFacetMenu(facet) });
		anchors.push(anchor);
	}
	facetsNode.replaceChildren(...anchors);
}

function renderFacetButtons() {
	for (const facet of FACETS.filter((item) => menus.has(item.key))) {
		const { button } = menus.get(facet.key);
		const selected = state.filters[facet.key].size;
		// The filter line names the selected values; the button only shows that some are selected.
		fill(button, facet.label, icon("down"));
		button.toggleAttribute("data-active", selected > 0);
		const disabled = facetOptions(facet).length < 2 && selected === 0;
		if (disabled && state.menu === facet.key) {
			closeMenu();
			searchInput.focus();
		}
		button.disabled = disabled;
		if (state.menu === facet.key) {
			renderFacetMenu(facet);
		}
	}
}

function facetOptions(facet) {
	const base = state.rows.filter((item) => matches(item, facet.key));
	const counts = new Map();
	for (const row of base) {
		counts.set(row[facet.key], (counts.get(row[facet.key]) || 0) + 1);
	}
	for (const value of state.filters[facet.key]) {
		if (!counts.has(value)) {
			const count = (facet.key === "region" || facet.key === "city") && value.includes(GEO_SEP)
				? base.filter((row) => matchesGeo(row, facet.key, value)).length
				: 0;
			counts.set(value, count);
		}
	}
	return [...counts].map(([value, count]) => ({ value, count })).sort((a, b) => {
		return (a.value === "") - (b.value === "") || b.count - a.count
			|| collator.compare(optionText(facet, a.value), optionText(facet, b.value));
	});
}

function openFacetMenu(facet) {
	const { pop } = menus.get(facet.key);
	$("input", pop).value = "";
	renderFacetMenu(facet);
}

function renderFacetMenu(facet) {
	const { pop } = menus.get(facet.key);
	const search = $("input", pop);
	const query = search.value.trim().toLowerCase();
	const options = facetOptions(facet);
	const shown = options.filter(({ value }) => optionText(facet, value).toLowerCase().includes(query));
	search.parentElement.hidden = options.length < 8;
	$(".menu-list", pop).replaceChildren(...(shown.length > 0 ? shown.map(({ value, count }) => {
		const box = h("input", {
			type: "checkbox",
			onchange() {
				toggleFilter(facet.key, value);
				const next = [...pop.querySelectorAll(".opt input")].find((item) => item.value === value);
				const fallback = !search.parentElement.hidden ? search : $(".menu-foot .btn", pop);
				(next || fallback).focus();
			},
		});
		box.value = value;
		box.checked = state.filters[facet.key].has(value);
		return h("label", { class: "opt", "data-zero": count === 0 }, box, optionName(facet, value),
			h("span", { class: "opt-n", text: fmt(count) }));
	}) : [h("p", { class: "menu-empty", text: `No ${facet.label.toLowerCase()} matches.` })]));
	const selected = state.filters[facet.key].size;
	const foot = selected ? `${fmt(selected)} selected` : plural(options.length, "value");
	$(".menu-foot span", pop).textContent = foot;
}

function optionText(facet, value) {
	if (value === "") {
		return facet.none;
	}
	if (facet.key === "network") {
		return `${value} ${state.orgs.get(value)}`;
	}
	return facet.key === "region" || facet.key === "city" ? geoFilterLabel(facet.key, value) : value;
}

function optionName(facet, value) {
	if (value === "") {
		return h("span", { class: "opt-name", "data-none": true, text: facet.none });
	}
	if (facet.key === "network") {
		return h("span", { class: "opt-name", "data-tip": optionText(facet, value), "data-tip-clip": "" },
			h("span", { class: "mono", text: value }), ` ${state.orgs.get(value)}`);
	}
	if (facet.key === "country") {
		return h("span", { class: "opt-name" }, countryFlag(state.isos.get(value)), value);
	}
	return h("span", { class: "opt-name", text: optionText(facet, value) });
}

// ---------- Menus ----------

function menuEntry(name, renderMenu) {
	const button = $(`[data-menu-button="${name}"]`);
	button.addEventListener("click", () => toggleMenu(name));
	return { anchor: button.parentElement, button, pop: $(`[data-menu="${name}"]`), render: renderMenu };
}

function toggleMenu(name) {
	if (state.menu === name) {
		closeMenu();
	} else {
		openMenu(name);
	}
}

function openMenu(name) {
	closeMenu();
	const menu = menus.get(name);
	state.menu = name;
	menu.render(menu.pop);
	menu.pop.hidden = false;
	menu.button.setAttribute("aria-expanded", "true");
	// The menu moves with its button. It is only shifted to stay inside the viewport.
	menu.pop.style.setProperty("--shift", "0px");
	const rect = menu.pop.getBoundingClientRect();
	const shift = Math.max(8 - rect.left, 0) || Math.min(window.innerWidth - 8 - rect.right, 0);
	menu.pop.style.setProperty("--shift", `${shift}px`);
	const search = $(".menu-search:not([hidden]) input", menu.pop);
	if (search && window.matchMedia("(hover: hover)").matches) {
		search.focus();
	}
}

function closeMenu() {
	if (!state.menu) {
		return;
	}
	const menu = menus.get(state.menu);
	menu.pop.hidden = true;
	menu.button.setAttribute("aria-expanded", "false");
	state.menu = null;
}

function renderCopyMenu(pop) {
	const count = state.visible.length;
	const item = (format, name, hint) => h("button", {
		class: "act",
		type: "button",
		onclick() {
			closeMenu();
			void copyWithToast(exportRows(format), `Copied ${plural(count, "row")} as ${name.toLowerCase()}`);
		},
	}, name, h("small", { text: hint }));
	pop.replaceChildren(
		h("p", {
			class: "actions-h",
			text: count === state.rows.length
				? `All ${plural(count, "row")}`
				: `${plural(count, "row")} shown`,
		}),
		item("lines", "IPs, one per line", "txt"),
		item("commas", "IPs, comma-separated", "txt"),
		item("csv", "Table as CSV", "csv"),
		item("md", "Table as Markdown", "md"),
		item("json", "Full details as JSON", "json"),
	);
}

function exportRows(format) {
	const rows = state.visible;
	if (format === "lines" || format === "commas") {
		return rows.map((row) => row.ip).join(format === "lines" ? "\n" : ", ");
	}
	if (format === "json") {
		return JSON.stringify(rows.map((row) => row.entry), null, 2);
	}
	const header = ["IP", "Seen", "Kind", "Country", "Region", "City", "ASN", "Organization", "Flags"];
	const cells = (row) => [
		row.ip, String(row.seen), row.kind, row.country, row.region, row.city, row.network, row.org,
		row.tags.join("; "),
	];
	if (format === "csv") {
		const csvCell = (value) => (/[",\n]/.test(value) ? `"${value.replaceAll("\"", "\"\"")}"` : value);
		return [header, ...rows.map(cells)].map((line) => line.map(csvCell).join(",")).join("\n");
	}
	const mdLine = (line) => `| ${line.map((value) => value.replaceAll("|", "\\|") || "—").join(" | ")} |`;
	const lines = [header, header.map(() => "---"), ...rows.map(cells)];
	return lines.map(mdLine).join("\n");
}

function renderShareMenu(pop) {
	const link = h("input", {
		type: "text",
		readonly: true,
		"aria-label": "Share link",
		placeholder: "Creating link…",
	});
	const copy = h("button", {
		class: "btn btn-primary",
		type: "button",
		disabled: true,
		text: "Copy link",
		onclick: () => void copyWithToast(link.value, "Share link copied"),
	});
	const status = h("p", { class: "share-state", role: "status" });
	const { unique } = state.lookup.report.stats;
	const copyNote = unique > state.rows.length
		? `The link shares all ${plural(unique, "unique IP")} from this input (${fmt(state.rows.length)} `
			+ "shown in the table). Other text is not shared."
		: `The link replays these ${plural(unique, "IP")}. The rest of the text is not shared.`;
	pop.replaceChildren(
		h("h2", { class: "h", text: "Share this lookup" }),
		h("p", { text: copyNote }),
		h("div", { class: "share-link" }, link, copy),
		status,
		h("p", { text: "Links expire after 7 days without visits." }),
	);
	void fillShareLink(pop, link, copy, status);
}

// A share link is created once for the looked-up IPs and reused while they stay the same.
async function fillShareLink(pop, link, copy, status) {
	const { lookup } = state;
	try {
		if (!shareLinks.has(lookup.body)) {
			const ips = new URLSearchParams(lookup.body).get("input");
			const creating = request("/api/shares", jsonRequest({ input: ips }))
				.then((created) => created.path);
			shareLinks.set(lookup.body, creating);
			creating.catch(() => {
				if (shareLinks.get(lookup.body) === creating) {
					shareLinks.delete(lookup.body);
				}
			});
		}
		const path = await shareLinks.get(lookup.body);
		if (state.lookup !== lookup || state.menu !== "share" || !link.isConnected) {
			return;
		}
		link.value = new URL(path, window.location.origin).href;
		copy.disabled = false;
		link.select();
		await writeClipboard(link.value);
		if (link.isConnected) {
			status.textContent = "Link copied";
		}
	} catch (err) {
		if (state.lookup !== lookup || state.menu !== "share" || !link.isConnected) {
			return;
		}
		if (link.value) {
			status.textContent = "Link ready. Use Copy link.";
			return;
		}
		status.dataset.tone = "error";
		status.textContent = err.message;
	}
}

// ---------- Inspector ----------

function select(index, { focusRow = false, focusNav = "" } = {}) {
	if (index !== state.selected) {
		state.allContexts = false;
	}
	const wasOpen = state.inspectorOpen;
	const row = rowByIndex(index);
	if (!wasOpen) {
		state.inspectorOpener = row.tr;
	}
	state.selected = index;
	state.inspectorOpen = true;
	updateRowStates();
	renderInspector(focusNav);
	if (!desktop.matches) {
		if (!wasOpen) {
			focusInspector();
		}
	} else if (focusRow) {
		if (!focusNav) {
			row.tr.focus({ preventScroll: true });
		}
		row.tr.scrollIntoView({ block: "nearest" });
	}
}

function closeInspector() {
	const row = rowByIndex(state.selected);
	const opener = state.inspectorOpener;
	const restoreFocus = !desktop.matches || inspector.contains(document.activeElement);
	state.selected = null;
	state.inspectorOpen = false;
	state.inspectorOpener = null;
	updateRowStates();
	renderInspector();
	if (restoreFocus) {
		const target = !desktop.matches && opener?.isConnected ? opener : row?.tr || overviewButton;
		target.focus({ preventScroll: true });
	}
}

function focusInspector() {
	const first = focusables(inspector)[0];
	if (first) {
		first.focus();
	}
}

function focusables(root) {
	const selector = "a[href], button:not(:disabled), input:not(:disabled), textarea:not(:disabled), "
		+ "select:not(:disabled), [tabindex]:not([tabindex=\"-1\"])";
	return [...root.querySelectorAll(selector)].filter((node) => {
		return node.getClientRects().length > 0 && window.getComputedStyle(node).visibility !== "hidden";
	});
}

function trapTab(event, root) {
	const items = focusables(root);
	if (items.length === 0) {
		return;
	}
	const first = items[0];
	const last = items[items.length - 1];
	const active = document.activeElement;
	if (event.shiftKey && (active === first || !root.contains(active))) {
		event.preventDefault();
		last.focus();
	} else if (!event.shiftKey && (active === last || !root.contains(active))) {
		event.preventDefault();
		first.focus();
	}
}

function moveSelection(delta) {
	if (state.visible.length === 0) {
		return;
	}
	const focused = document.activeElement.closest("tr[data-index]");
	const current = state.visible.findIndex((row) => {
		return row.index === (state.selected ?? (focused ? Number(focused.dataset.index) : -1));
	});
	const next = current === -1 ? (delta > 0 ? 0 : state.visible.length - 1) : current + delta;
	select(state.visible[Math.max(0, Math.min(state.visible.length - 1, next))].index, { focusRow: true });
}

function renderInspector(forcedFocus = "") {
	const hadFocus = inspector.contains(document.activeElement);
	const focusKey = forcedFocus || (hadFocus ? document.activeElement.dataset.inspFocus || "" : "");
	const row = rowByIndex(state.selected);
	const open = Boolean(row) && state.inspectorOpen;
	inspector.toggleAttribute("data-open", open);
	inspector.setAttribute("aria-hidden", String(!open));
	if (!row) {
		state.inspectorOpen = false;
		delete inspector.dataset.ip;
		inspector.replaceChildren();
		return;
	}
	const scroller = $(".insp-scroll", inspector);
	const scrollTop = scroller && inspector.dataset.ip === row.ip ? scroller.scrollTop : 0;
	const position = state.visible.indexOf(row);
	const step = (delta, nav) => {
		select(state.visible[position + delta].index, { focusRow: desktop.matches, focusNav: nav });
	};
	const seen = state.columns.some((column) => column.key === "seen") ? ` · ${fmt(row.seen)}× in input` : "";

	const prevBtn = iconButton("up", "Previous IP", () => step(-1, "prev"), position === 0);
	const last = position === state.visible.length - 1;
	const nextBtn = iconButton("down", "Next IP", () => step(1, "next"), last);
	prevBtn.dataset.inspFocus = "prev";
	nextBtn.dataset.inspFocus = "next";
	const head = h("header", { class: "insp-head" },
		h("div", { class: "insp-top" },
			h("button", { class: "btn back-btn", type: "button", onclick: closeInspector },
				icon("left"), "Results"),
			h("span", {
				class: "insp-pos", text: `Row ${fmt(position + 1)} of ${fmt(state.visible.length)}`,
			}),
			prevBtn,
			nextBtn,
			iconButton("x", "Close details", closeInspector)),
		h("div", { class: "insp-ip" },
			h("h2", { "data-long": row.ip.length > 24 }, ipText(row.ip)), copyButton(row.ip, "Copy IP")),
		h("div", { class: "insp-meta" },
			h("span", { text: `${row.family} · ${row.kind}${seen}` }),
			h("span", { class: "insp-copy" },
				h("button", {
					class: "link-btn",
					type: "button",
					text: "Copy details",
					onclick: () => void copyWithToast(detailsText(row), `Copied details of ${row.ip}`),
				}),
				h("button", {
					class: "link-btn",
					type: "button",
					text: "Copy JSON",
					onclick: () => void copyWithToast(
						JSON.stringify(row.entry, null, 2), `Copied ${row.ip} as JSON`),
				}))));
	const body = h("div", { class: "insp-scroll" },
		flagsSection(row), locationSection(row, true), networkSection(row, true), contextSection(row));
	inspector.replaceChildren(head, body);
	inspector.dataset.ip = row.ip;
	body.scrollTop = scrollTop;
	restoreInspectorFocus(hadFocus || Boolean(forcedFocus), focusKey);
}

function restoreInspectorFocus(hadFocus, focusKey) {
	if (!hadFocus || (!desktop.matches && !state.inspectorOpen)) {
		return;
	}
	const target = focusKey ? $(`[data-insp-focus="${CSS.escape(focusKey)}"]`, inspector) : null;
	if (target && !target.disabled) {
		target.focus();
	} else {
		focusInspector();
	}
}

// The overview answers the usual questions in a fixed order: which flags matched, where the IPs are, and
// whose networks they are on. Each part counts the rows that match every filter except its own, like the
// filter menus, so a selection keeps its context. Its rows are the filters for those values.
const FLAG_GROUPS = [
	{ fam: "any", label: "Any flag" },
	{ fam: "none", label: "No flags" },
	{ fam: "sanctions", label: "Sanctions" },
	{ fam: "risk", label: "High risk" },
	{ fam: "anon", label: "Anonymizers" },
	{ fam: "bots", label: "Bots" },
	{ fam: "dc", label: "Datacenter" },
	{ fam: "bogon", label: "Not routable" },
];

// Any flag and No flags sum up the whole lookup: they lead, on the label line of the flags.
function isSummary(group) {
	return group.fam === "none" || group.fam === "any";
}

// The other groups are ordered by how many IPs of the lookup they match. The order is fixed per lookup,
// so filtering changes the numbers but never moves a row. Every flag group stays listed: a zero is an
// answer too.
function buildFlagGroups() {
	return FLAG_GROUPS.map((group) => {
		const tags = group.fam === "any"
			? [ANY_FLAG]
			: TAG_ORDER.filter((tag) => TAGS.get(tag).fam === group.fam && state.batchTags.has(tag));
		return { ...group, tags, total: countGroup(state.rows, tags) };
	}).filter((group) => group.total > 0 || !["any", "bogon"].includes(group.fam))
		.sort((a, b) => isSummary(b) - isSummary(a) || (isSummary(a) ? 0 : b.total - a.total));
}

function countGroup(rows, tags) {
	return rows.filter((row) => {
		return (tags.includes(ANY_FLAG) && row.flags.length > 0)
			|| row.tags.some((tag) => tags.includes(tag));
	}).length;
}

function renderOverviewStrip() {
	const focusKey = overviewBody.contains(document.activeElement)
		? document.activeElement.dataset.ovFocus
		: "";
	const offsets = new Map([...overviewBody.querySelectorAll("[data-ov-list]")]
		.map((list) => [list.dataset.ovList, list.scrollTop]));
	overviewStrip.toggleAttribute("data-collapsed", !state.overviewOpen);
	renderOverviewButton();
	const base = state.rows.filter((row) => matches(row, "tags"));
	const active = state.filters.tags;
	const groups = state.flagGroups.map((group) => ({
		...group,
		count: countGroup(base, group.tags),
		on: group.tags.length > 0 && group.tags.every((tag) => active.has(tag)),
		some: group.tags.some((tag) => active.has(tag)),
	}));
	state.ovContentHeight = 0;
	fill(overviewBody, state.overviewOpen
		? [ovFlags(groups, base), ovCountriesCard(), ovNetworksCard()]
		: ovSummary(groups));
	applyOverviewHeight();
	for (const list of overviewBody.querySelectorAll("[data-ov-list]")) {
		list.scrollTop = offsets.get(list.dataset.ovList) || 0;
	}
	if (focusKey) {
		restoreOverviewFocus(focusKey);
	}
}

function restoreOverviewFocus(focusKey) {
	const buttons = [...overviewBody.querySelectorAll("[data-ov-focus]")];
	const exact = buttons.find((node) => node.dataset.ovFocus === focusKey);
	if (exact) {
		exact.focus({ preventScroll: true });
		return;
	}
	const match = focusKey.match(/^(city|region):([^:]*):(?:([^:]*):)?(.*)$/);
	if (!match) {
		return;
	}
	const [, kind, country, , name] = match;
	const fallback = (kind === "city"
		&& buttons.find((node) => node.dataset.ovCity === `${country}${GEO_SEP}${name}`))
		|| buttons.find((node) => node.dataset.ovFocus === `country:${country}`);
	fallback?.focus({ preventScroll: true });
}

function renderOverviewButton() {
	const away = overviewButton.hasAttribute("data-away");
	fill(overviewButton, "Overview", icon(away ? "arrow-up" : "down"));
	overviewButton.setAttribute("aria-expanded", String(state.overviewOpen));
	overviewButton.dataset.tip = away
		? "Scroll up to the overview"
		: `${state.overviewOpen ? "Hide" : "Show"} overview`;
}

function groupButton(group, className, children) {
	const pressed = group.on ? "true" : group.some ? "mixed" : "false";
	const label = group.count === 0 ? `${group.label}: none` : `${group.label}: ${fmt(group.count)}`;
	return h("button", {
		class: className,
		type: "button",
		"aria-pressed": pressed,
		"aria-label": `${label}. ${group.on ? "Remove filter" : "Filter"}`,
		"data-ov-focus": `group:${group.fam}`,
		disabled: group.total === 0,
		onclick: () => toggleGroup(group.tags, group.on),
	}, children);
}

// The collapsed overview: one line of flag groups that still filters.
function ovSummary(groups) {
	return h("ul", { class: "ov-sum" }, groups.filter((group) => group.total > 0).map((group) => {
		return h("li", { "data-fam": group.fam, "data-zero": group.count === 0 },
			groupButton(group, "ov-sum-item", [
				h("span", { class: "ovc-dot" }), group.label, steadyCount("strong", group.count, group.total),
			]));
	}));
}

// Each group lists every flag of it found in this lookup. A flag carries its own count only when the group
// has several; a single flag would repeat the group's count.
function ovFlags(groups, base) {
	const counts = countTags(base);
	const active = state.filters.tags;
	return h("div", { class: "ovc-card ovc-flags", "data-active": active.size > 0 },
		h("div", { class: "ovc-head" },
			h("h3", { class: "sub-h", text: "Flags" }),
			ovSums(groups.filter(isSummary), base)),
		h("ul", { class: "ovc-list" }, groups.filter((group) => !isSummary(group)).map((group) => {
			const meter = h("span", { class: "ovc-meter" });
			const share = group.count === 0 ? 0 : Math.max(3, (group.count / base.length) * 100);
			meter.style.setProperty("--w", `${share}%`);
			const tags = group.tags.filter((tag) => TAGS.has(tag) && tag !== NO_FLAGS);
			return h("li", { class: "ovc-group", "data-fam": group.fam, "data-zero": group.count === 0 },
				groupButton(group, "ovc-name", [
					h("span", { class: "ovc-dot" }),
					h("span", { class: "ovc-label", text: group.label }),
					group.count === 0
						? h("span", { class: "ovc-none", text: "None" })
						: [h("strong", { class: "ovc-n", text: fmt(group.count) }),
							h("span", { class: "ovc-pct", text: pct(group.count, base.length) })],
					h("span", { class: "ovc-track" }, meter),
				]),
				tags.length > 0 ? h("span", { class: "ovc-tags" }, tags.map((tag) => h("button", {
					...tagAttrs(tag),
					class: "ovc-tag",
					type: "button",
					"aria-pressed": String(active.has(tag)),
					"data-zero": !counts.get(tag),
					"data-ov-focus": `tag:${tag}`,
					onclick: () => toggleFilter("tags", tag),
				}, tag, tags.length > 1
					? steadyCount("b", counts.get(tag) || 0, state.batchTags.get(tag))
					: null))) : null);
		})));
}

// Any flag and No flags lead the label line. The rule under it is the whole lookup, split between them
// like the bar of a list row; what is left of it is the rest, the addresses that are not routable.
function ovSums(sums, base) {
	const rest = base.length - sums.reduce((sum, group) => sum + group.count, 0);
	const part = (count, fam) => {
		const node = h("span", { "data-fam": fam });
		node.style.setProperty("--n", count);
		return node;
	};
	const parts = sums.filter(({ count }) => count > 0).map(({ count, fam }) => part(count, fam));
	if (rest > 0) {
		parts.push(part(rest));
	}
	return [
		h("ul", { class: "ovc-sums" }, sums.map((group) => {
			const share = group.count === 0 ? "0%" : pct(group.count, base.length);
			return h("li", { "data-fam": group.fam, "data-zero": group.count === 0 },
				groupButton(group, "ovc-sum", [
					h("span", { class: "ovc-dot" }),
					h("span", { class: "ovc-label", text: group.label }),
					steadyCount("strong", group.count, group.total),
					h("span", { class: "ovc-pct", text: share }),
				]));
		})),
		h("span", { class: "ovc-rule", "aria-hidden": "true" }, parts),
	];
}

// A count keeps the width of its unfiltered value, so filtering never rewraps a line of the overview.
function steadyCount(tag, count, widest) {
	const node = h(tag, { class: "ovc-steady", text: fmt(count) });
	node.style.setProperty("--digits", fmt(widest).length);
	return node;
}

function toggleGroup(tags, on) {
	for (const tag of tags) {
		if (on) {
			state.filters.tags.delete(tag);
		} else {
			state.filters.tags.add(tag);
		}
	}
	render();
}

function ovBar(count, marked, top) {
	const bar = h("span", { class: "ovc-bar" }, h("span", { class: "ovc-bar-f" }));
	bar.style.setProperty("--w", `${Math.max(3, (count / top) * 100)}%`);
	bar.style.setProperty("--f", `${count === 0 ? 0 : (marked / count) * 100}%`);
	return bar;
}

function applyOverviewHeight() {
	if (!state.overviewOpen || !state.ovHeight) {
		overviewStrip.style.removeProperty("--ov-list-h");
		return;
	}
	const maxCap = Math.max(360, Math.round(window.innerHeight * 0.72));
	const height = Math.min(state.ovHeight, state.ovContentHeight, maxCap);
	if (height > 121) {
		overviewStrip.style.setProperty("--ov-list-h", `${height}px`);
	} else {
		overviewStrip.style.removeProperty("--ov-list-h");
	}
}

function setOverviewHeight(height) {
	state.ovHeight = height;
	savePreference(OVERVIEW_HEIGHT_KEY, height ? String(height) : null);
	applyOverviewHeight();
}

function initOverviewResize() {
	let drag = null;
	let dragged = false;
	const maxHeight = () => Math.min(
		Math.max(360, Math.round(window.innerHeight * 0.72)),
		Math.max(121, state.ovContentHeight),
	);
	const endDrag = (event) => {
		if (!drag || event.pointerId !== drag.id) {
			return;
		}
		dragged = drag.moved;
		if (dragged) {
			window.setTimeout(() => { dragged = false; }, 0);
			const box = $(".ovc-box", overviewStrip);
			overviewStrip.style.removeProperty("--ov-list-h");
			const natural = box ? box.getBoundingClientRect().height : 121;
			setOverviewHeight(state.ovHeight && state.ovHeight > natural + 6 ? state.ovHeight : null);
		}
		drag = null;
		delete overviewResize.dataset.dragging;
		if (overviewResize.hasPointerCapture(event.pointerId)) {
			overviewResize.releasePointerCapture(event.pointerId);
		}
	};
	overviewResize.addEventListener("pointerdown", (event) => {
		if (event.button !== 0) {
			return;
		}
		const box = $(".ovc-box", overviewStrip);
		if (!box) {
			return;
		}
		drag = {
			id: event.pointerId, startY: event.clientY, startH: box.getBoundingClientRect().height,
			moved: false,
		};
		overviewResize.setPointerCapture(event.pointerId);
		showTip(null);
	});
	overviewResize.addEventListener("pointermove", (event) => {
		if (!drag || event.pointerId !== drag.id) {
			return;
		}
		const dy = event.clientY - drag.startY;
		if (!drag.moved && Math.abs(dy) < 4) {
			return;
		}
		if (!drag.moved) {
			drag.moved = true;
			overviewResize.dataset.dragging = "";
		}
		const next = Math.round(Math.max(121, Math.min(maxHeight(), drag.startH + dy)));
		state.ovHeight = next <= 128 ? null : next;
		applyOverviewHeight();
	});
	overviewResize.addEventListener("pointerup", endDrag);
	overviewResize.addEventListener("pointercancel", endDrag);
	overviewResize.addEventListener("click", () => {
		if (dragged) {
			dragged = false;
			return;
		}
		const box = $(".ovc-box", overviewStrip);
		const current = box ? box.getBoundingClientRect().height : 0;
		const tall = Math.min(440, Math.round(window.innerHeight * 0.52), maxHeight());
		setOverviewHeight(current < Math.min(280, tall - 20) ? tall : null);
	});
	overviewResize.addEventListener("dblclick", () => {
		setOverviewHeight(null);
	});
	overviewResize.addEventListener("keydown", (event) => {
		if (event.key !== "ArrowDown" && event.key !== "ArrowUp") {
			return;
		}
		event.preventDefault();
		const box = $(".ovc-box", overviewStrip);
		const current = box ? box.getBoundingClientRect().height : 121;
		const delta = event.key === "ArrowDown" ? 54 : -54;
		const next = Math.round(Math.max(121, Math.min(maxHeight(), current + delta)));
		setOverviewHeight(next <= 128 ? null : next);
	});
}

function toggleGeoLevel(level) {
	if (level === "regions") {
		state.geoRegions = !state.geoRegions;
	} else {
		state.geoCities = !state.geoCities;
	}
	const saved = [state.geoRegions && "regions", state.geoCities && "cities"].filter(Boolean).join(",");
	savePreference(OVERVIEW_GEO_KEY, saved || null);
	renderOverviewStrip();
}

function groupGeo(rows, key) {
	const counts = new Map();
	for (const row of rows) {
		const value = row[key];
		if (!value) {
			continue;
		}
		const item = counts.get(value) || { value, count: 0, marked: 0 };
		item.count += 1;
		if (row.flags.length > 0) {
			item.marked += 1;
		}
		counts.set(value, item);
	}
	return [...counts.values()];
}

function mergeGeoNames(items, names) {
	const seen = new Set(items.map((item) => item.value));
	for (const value of names) {
		if (value && !seen.has(value)) {
			seen.add(value);
			items.push({ value, count: 0, marked: 0 });
		}
	}
	return items.sort((a, b) => b.count - a.count || collator.compare(a.value, b.value));
}

function selectedGeoNames(key, country, region, allRows) {
	const names = [];
	for (const val of state.filters[key]) {
		if (!val.includes(GEO_SEP)) {
			if (allRows.some((row) => row[key] === val)) {
				names.push(val);
			}
			continue;
		}
		const parts = val.split(GEO_SEP);
		if (parts[0] !== country) {
			continue;
		}
		if (key === "region") {
			if (allRows.some((row) => row.region === parts[1])) {
				names.push(parts[1]);
			}
		} else if ((parts[1] === "*" || parts[1] === region) && allRows.some((row) => row.city === parts[2])) {
			names.push(parts[2]);
		}
	}
	return names;
}

// Countries in the overview, with optional Region and City breakdowns nested underneath.
function ovCountriesCard() {
	const facet = FACETS.find((item) => item.key === "country");
	const options = facetOptions(facet).filter(({ value }) => value !== "");
	const countryBase = state.rows.filter((row) => matches(row, "country"));
	const regionBase = state.rows.filter((row) => matches(row, "region"));
	const cityBase = state.rows.filter((row) => matches(row, "city"));
	const flagged = new Map();
	for (const row of countryBase) {
		if (row.flags.length > 0) {
			flagged.set(row.country, (flagged.get(row.country) || 0) + 1);
		}
	}
	const regionCountries = new Map();
	const cityScopes = new Map();
	const cityCountries = new Map();
	const addScope = (map, name, scope) => {
		let set = map.get(name);
		if (!set) {
			set = new Set();
			map.set(name, set);
		}
		set.add(scope);
	};
	for (const row of state.rows) {
		if (!row.country) {
			continue;
		}
		if (row.region) {
			addScope(regionCountries, row.region, row.country);
		}
		if (row.city) {
			addScope(cityScopes, row.city, `${row.country}${GEO_SEP}${row.region}`);
			addScope(cityCountries, row.city, row.country);
		}
	}
	const regionFilterVal = (country, region) => (
		regionCountries.get(region).size > 1 ? `${country}${GEO_SEP}${region}` : region
	);
	const cityFilterVal = (country, region, city) => (
		cityScopes.get(city).size > 1 ? `${country}${GEO_SEP}${region}${GEO_SEP}${city}` : city
	);
	const flatCityFilterVal = (country, city) => (
		cityCountries.get(city).size > 1 ? `${country}${GEO_SEP}*${GEO_SEP}${city}` : city
	);

	const countryFilter = state.filters.country;
	const regionFilter = state.filters.region;
	const cityFilter = state.filters.city;
	// Keep parent countries for other matching regions/cities so multi-select works across countries.
	const allCountries = options.slice();
	if (countryFilter.size === 0 && (regionFilter.size > 0 || cityFilter.size > 0)) {
		const seenCountries = new Set(allCountries.map(({ value }) => value));
		const extras = [];
		const addExtraCountries = (rows) => {
			for (const row of rows) {
				if (row.country && !seenCountries.has(row.country)) {
					seenCountries.add(row.country);
					extras.push({ value: row.country, count: 0 });
				}
			}
		};
		if (regionFilter.size > 0) {
			addExtraCountries(regionBase);
		}
		if (cityFilter.size > 0) {
			addExtraCountries(cityBase);
		}
		extras.sort((a, b) => collator.compare(a.value, b.value));
		allCountries.push(...extras);
	}
	const eligible = new Set(
		(countryFilter.size === 0 ? allCountries : allCountries.filter(({ value }) => countryFilter.has(value)))
			.map(({ value }) => value),
	);
	const lookupHasRegions = regionCountries.size > 0;
	const lookupHasCities = cityCountries.size > 0;
	const curRegions = new Set(
		regionBase.filter((row) => eligible.has(row.country) && row.region).map((row) => row.region),
	);
	if (cityFilter.size > 0 && regionFilter.size === 0) {
		for (const row of cityBase) {
			if (eligible.has(row.country) && row.region) {
				curRegions.add(row.region);
			}
		}
	}
	const curCities = new Set(
		cityBase.filter((row) => eligible.has(row.country) && row.city).map((row) => row.city),
	);
	const hasRegions = curRegions.size > 0 || regionFilter.size > 0;
	const hasCities = curCities.size > 0 || cityFilter.size > 0;
	const levels = { regions: hasRegions && state.geoRegions, cities: hasCities && state.geoCities };

	const items = [];
	for (const { value: country, count } of allCountries) {
		items.push({
			key: "country", depth: 0, value: country, filterValue: country, bareValue: country,
			countryWild: "", count, marked: flagged.get(country) || 0,
			focus: `country:${country}`, cityKey: "", context: "",
		});
		if (!eligible.has(country) || (!levels.regions && !levels.cities)) {
			continue;
		}
		const cRegRows = regionBase.filter((row) => row.country === country);
		const cCityRows = cityBase.filter((row) => row.country === country);
		const cAllRows = state.rows.filter((row) => row.country === country);
		if (levels.regions) {
			const extraRegions = selectedGeoNames("region", country, "", cAllRows);
			if (levels.cities && regionFilter.size === 0) {
				for (const row of cCityRows) {
					if (row.region) {
						extraRegions.push(row.region);
					}
				}
			}
			for (const reg of mergeGeoNames(groupGeo(cRegRows, "region"), extraRegions)) {
				const regFV = regionFilterVal(country, reg.value);
				items.push({
					key: "region", depth: 1, value: reg.value, filterValue: regFV, bareValue: reg.value,
					countryWild: "", count: reg.count, marked: reg.marked,
					focus: `region:${country}:${reg.value}`, cityKey: "", context: country,
				});
				if (!levels.cities || (regionFilter.size > 0
					&& !geoCoveringFilter("region", regFV, reg.value))) {
					continue;
				}
				const rCityRows = cCityRows.filter((row) => row.region === reg.value);
				const rAllRows = cAllRows.filter((row) => row.region === reg.value);
				const extraCities = selectedGeoNames("city", country, reg.value, rAllRows);
				for (const ct of mergeGeoNames(groupGeo(rCityRows, "city"), extraCities)) {
					const ctFV = cityFilterVal(country, reg.value, ct.value);
					items.push({
						key: "city", depth: 2, value: ct.value, filterValue: ctFV, bareValue: ct.value,
						countryWild: `${country}${GEO_SEP}*${GEO_SEP}${ct.value}`,
						count: ct.count, marked: ct.marked,
						focus: `city:${country}:${reg.value}:${ct.value}`,
						cityKey: `${country}${GEO_SEP}${ct.value}`, context: `${reg.value}, ${country}`,
					});
				}
			}
			if (levels.cities && regionFilter.size === 0) {
				const noRegCities = cCityRows.filter((row) => !row.region);
				const noRegAll = cAllRows.filter((row) => !row.region);
				const extraNoReg = selectedGeoNames("city", country, "", noRegAll);
				for (const ct of mergeGeoNames(groupGeo(noRegCities, "city"), extraNoReg)) {
					const ctFV = cityFilterVal(country, "", ct.value);
					items.push({
						key: "city", depth: 1, value: ct.value, filterValue: ctFV, bareValue: ct.value,
						countryWild: `${country}${GEO_SEP}*${GEO_SEP}${ct.value}`,
						count: ct.count, marked: ct.marked, focus: `city:${country}::${ct.value}`,
						cityKey: `${country}${GEO_SEP}${ct.value}`, context: country,
					});
				}
			}
		} else {
			const extraFlat = selectedGeoNames("city", country, "*", cAllRows);
			for (const ct of mergeGeoNames(groupGeo(cCityRows, "city"), extraFlat)) {
				const ctFV = flatCityFilterVal(country, ct.value);
				items.push({
					key: "city", depth: 1, value: ct.value, filterValue: ctFV, bareValue: ct.value,
					countryWild: "", count: ct.count, marked: ct.marked,
					focus: `city:${country}::${ct.value}`, cityKey: `${country}${GEO_SEP}${ct.value}`,
					context: country,
				});
			}
			for (const val of cityFilter) {
				if (!val.includes(GEO_SEP)) {
					continue;
				}
				const [c, r, ct] = val.split(GEO_SEP);
				if (c !== country || r === "*" || !cAllRows.some((row) => matchesGeo(row, "city", val))) {
					continue;
				}
				const matched = cCityRows.filter((row) => matchesGeo(row, "city", val));
				items.push({
					key: "city", depth: 1, value: geoFilterLabel("city", val), filterValue: val,
					bareValue: ct, countryWild: "", count: matched.length,
					marked: matched.filter((row) => row.flags.length > 0).length,
					focus: `city-scoped:${val}`, cityKey: `${country}${GEO_SEP}${ct}`,
					context: r ? `${r}, ${country}` : country,
				});
			}
		}
	}

	const top = Math.max(1, ...items.map((item) => item.count));
	const rows = items.map((item) => {
		const active = item.key === "country"
			? countryFilter.has(item.value)
			: Boolean(geoCoveringFilter(item.key, item.filterValue, item.bareValue, item.countryWild));
		const name = item.key === "country"
			? [countryFlag(state.isos.get(item.value) || ""), h("span", { class: "ovc-t", text: item.value })]
			: h("span", { class: "ovc-t", text: item.value });
		const place = item.context ? `${item.value} (${item.context})` : item.value;
		const label = `${place}: ${fmt(item.count)} IPs, ${fmt(item.marked)} flagged`;
		return h("button", {
			class: "ovc-row",
			type: "button",
			"data-level": item.key,
			"data-depth": item.depth || null,
			"aria-pressed": String(active),
			"aria-label": `${label}. ${active ? "Remove filter" : "Filter"}`,
			"data-zero": item.count === 0,
			"data-ov-focus": item.focus,
			"data-ov-city": item.cityKey || null,
			"data-tip": item.value,
			"data-tip-clip": true,
			onclick: () => (item.key === "country"
				? toggleFilter("country", item.value)
				: toggleGeoFilter(item.key, item.filterValue, item.bareValue, item.countryWild)),
		},
		h("span", { class: "ovc-rname" }, name),
		h("span", { class: "ovc-num", text: item.marked > 0 ? fmt(item.marked) : "" }),
		h("strong", { class: "ovc-num", text: fmt(item.count) }),
		ovBar(item.count, item.marked, top));
	});

	const geoToggle = (level, text, active, disabled) => h("button", {
		class: "ovc-geo-t",
		type: "button",
		"aria-pressed": String(active),
		"data-ov-focus": `geo:${level}`,
		disabled,
		text,
		onclick: () => toggleGeoLevel(level),
	});
	const toggles = options.length > 0 && (lookupHasRegions || lookupHasCities)
		? h("div", { class: "ovc-geo-toggles", role: "group", "aria-label": "Breakdown levels" },
			lookupHasRegions ? geoToggle("regions", "Regions", levels.regions, !hasRegions) : null,
			lookupHasCities ? geoToggle("cities", "Cities", levels.cities, !hasCities) : null)
		: null;
	const expanded = levels.regions || levels.cities;
	const geoNeeded = items.reduce((sum, item) => sum + (item.depth ? 25 : 27), 0) + 12;
	state.ovContentHeight = Math.max(state.ovContentHeight, geoNeeded);
	const list = h("div", {
		class: "ovc-rows",
		"data-ov-list": "country",
		"data-active-country": countryFilter.size > 0,
		"data-active-region": regionFilter.size > 0,
		"data-active-city": cityFilter.size > 0,
	}, rows);
	return h("div", { class: "ovc-card ovc-top ovc-geo", "data-expanded": expanded },
		h("div", { class: "ovc-head" },
			h("h3", { class: "sub-h" }, "Countries", h("span", { class: "ovc-total", text: fmt(options.length) })),
			toggles,
			rows.length > 0 ? h("span", { class: "ovc-cols", "aria-hidden": "true" },
				h("span", { text: "Flagged" }),
				h("span", { text: "IPs" })) : null),
		rows.length > 0
			? h("div", { class: "ovc-box" }, list)
			: h("p", { class: "ovc-empty", text: "No countries in these results" }));
}

// Every network is in the list. The card is as tall as the flags beside it and scrolls inside, so the
// panel never changes height. A network is nearly always flagged as a whole or not at all, so its bar
// alone shows that share; one flagged in part says how much in its tooltip.
function ovNetworksCard() {
	const facet = FACETS.find((item) => item.key === "network");
	const options = facetOptions(facet).filter(({ value }) => value !== "");
	const flagged = new Map();
	for (const row of state.rows.filter((item) => matches(item, "network") && item.flags.length > 0)) {
		flagged.set(row.network, (flagged.get(row.network) || 0) + 1);
	}
	const top = options[0]?.count || 1;
	const rows = options.map(({ value, count }) => {
		const active = state.filters.network.has(value);
		const marked = flagged.get(value) || 0;
		const name = h("span", { class: "ovc-t", text: state.orgs.get(value) || value });
		const label = `${optionText(facet, value)}: ${fmt(count)} IPs, ${fmt(marked)} flagged`;
		const share = `${fmt(marked)} of ${fmt(count)} flagged`;
		return h("button", {
			class: "ovc-row",
			type: "button",
			"aria-pressed": String(active),
			"aria-label": `${label}. ${active ? "Remove filter" : "Filter"}`,
			"data-zero": count === 0,
			"data-ov-focus": `network:${value}`,
			"data-tip": `${state.orgs.get(value)}: ${share}`,
			"data-tip-clip": marked === 0 || marked === count,
			onclick: () => toggleFilter("network", value),
		},
		h("span", { class: "ovc-rname" }, name),
		h("span", { class: "mono ovc-asn", text: value }),
		h("strong", { class: "ovc-num", text: fmt(count) }),
		ovBar(count, marked, top));
	});
	const list = h("div", { class: "ovc-rows", "data-ov-list": "network" }, rows);
	state.ovContentHeight = Math.max(state.ovContentHeight, options.length * 27 + 12);
	const widestASN = options.reduce((width, { value }) => Math.max(width, value.length), 0);
	list.style.setProperty("--asn", widestASN);
	list.style.setProperty("--ips", fmt(top).length);
	return h("div", { class: "ovc-card ovc-top", "data-active": state.filters.network.size > 0 },
		h("div", { class: "ovc-head" },
			h("h3", { class: "sub-h" }, "Networks", h("span", { class: "ovc-total", text: fmt(options.length) })),
			rows.length > 0 ? h("span", { class: "ovc-cols", "aria-hidden": "true" },
				h("span", { text: "IPs" })) : null),
		rows.length > 0
			? h("div", { class: "ovc-box" }, list)
			: h("p", { class: "ovc-empty", text: "No networks in these results" }));
}

// ---------- Filter line ----------

// Every active filter, grouped by kind in a fixed order, each removable on its own. A flag group that is
// fully selected shows as the group. Flags, countries, networks, and the search look like what they are,
// so only regions, cities, and versions are named.
function renderFilterLine() {
	const chip = (content, label, remove, attrs = {}) => h("button", {
		...attrs,
		class: "fchip",
		type: "button",
		"aria-label": `Remove filter: ${label}`,
		onclick: remove,
	}, content, icon("x"));
	const tags = new Set(state.filters.tags);
	const flagChips = [];
	for (const group of state.flagGroups) {
		if (group.tags.length > 1 && group.tags.every((tag) => tags.has(tag))) {
			group.tags.forEach((tag) => tags.delete(tag));
			flagChips.push(chip([h("span", { class: "ovc-dot" }), group.label], group.label,
				() => toggleGroup(group.tags, true), { "data-fam": group.fam }));
		}
	}
	for (const tag of [ANY_FLAG, ...TAG_ORDER].filter((item) => tags.has(item))) {
		const remove = () => toggleFilter("tags", tag);
		if (tag === ANY_FLAG || tag === NO_FLAGS) {
			const name = tag === ANY_FLAG ? "Any flag" : NO_FLAGS;
			const fam = tag === ANY_FLAG ? "any" : "none";
			flagChips.push(chip([h("span", { class: "ovc-dot" }), name], name, remove, { "data-fam": fam }));
		} else {
			flagChips.push(chip(tag, tag, remove, { ...tagAttrs(tag), "data-flag": true }));
		}
	}
	const groups = [["", flagChips]];
	for (const facet of FACETS) {
		groups.push([facet.menu ? facet.label : "", [...state.filters[facet.key]].map((value) => {
			const text = facet.key === "network" ? state.orgs.get(value) || value : optionText(facet, value);
			let content = text;
			if (facet.key === "country") {
				content = [countryFlag(state.isos.get(value) || ""), text];
			} else if (facet.key === "network") {
				content = [text, h("span", { class: "mono fchip-asn", text: value })];
			}
			return chip(content, optionText(facet, value), () => toggleFilter(facet.key, value));
		})]);
	}
	if (state.query) {
		groups.push(["", [chip([icon("search"), searchInput.value.trim()], "search", clearSearch)]]);
	}
	const shown = groups.filter(([, chips]) => chips.length > 0);
	// The line exists only while filters are applied; it may push the table down, never anything above it.
	filterLine.hidden = shown.length === 0;
	fill(filterLine, shown.map(([name, chips]) => h("span", { class: "fgroup" },
		name ? h("span", { class: "fgroup-k", text: name }) : null, chips)));
}

function pct(count, total) {
	const value = (count / total) * 100;
	return `${value > 0 && value < 1 ? "<1" : Math.round(value)}%`;
}

// Each flag shows its definition in a tooltip, like flags everywhere else on the page.
function flagsSection(row) {
	let items;
	if (!row.routable) {
		const special = row.entry.specialUse;
		items = [whyItem(row.kind, special ? [specialUseReason(special)] : [])];
	} else if (row.flags.length === 0) {
		items = [whyItem(NO_FLAGS, [])];
	} else {
		items = row.flags.map((flag) => whyItem(flag, flagReasons(row, flag)));
	}
	return h("section", { class: "sec" }, h("h3", { class: "sub-h", text: "Flags" }),
		h("ul", { class: "why-list" }, items));
}

function whyItem(tag, lines) {
	const label = tagLabel(tag);
	label.tabIndex = 0;
	return h("li", { class: "why" }, label,
		lines.length > 0 && h("span", { class: "why-text" }, lines.map((line) => h("span", {}, line))));
}

// Only facts about this IP; what a flag means is in its definition.
function flagReasons(row, flag) {
	const entry = row.entry;
	const lastSeen = entry.publicProxyLastSeen;
	switch (flag) {
	case "High Risk":
		return entry.highRisk;
	case "VPN":
		return entry.vpnProvider ? [entry.vpnProvider] : [];
	case "Proxy":
	case "Possible Proxy":
		return lastSeen ? [`Last seen ${lastSeen}`] : [];
	case "Scanner":
		return [entry.scanner];
	case "Crawler":
		return [entry.crawler];
	case "Datacenter":
		return entry.cloud ? [cloudText(entry.cloud)] : [];
	}
	return [];
}

function cloudText(cloud) {
	return [cloud.provider, cloud.service, cloud.region].filter(Boolean).join(" · ");
}

function nonRoutableName(row) {
	if (row.entry.specialUse) {
		return row.entry.specialUse.name;
	}
	return row.kind === UNALLOCATED ? "Not allocated for public routing" : "Not publicly routable";
}

function specialUseReason(special) {
	const rfc = /RFC\s*(\d+)/.exec(special.rfc);
	const source = rfc
		? h("a", {
			href: `https://www.rfc-editor.org/rfc/rfc${rfc[1]}`,
			target: "_blank",
			rel: "noopener noreferrer",
		}, special.rfc)
		: special.rfc;
	return h("span", {}, special.name, " · ", source);
}

function locationSection(row, withFilters) {
	const geo = row.entry.geo;
	if (!geo) {
		return null;
	}
	const filter = (key) => withFilters && [key, row[key]];
	return fieldsSection("Location", [
		field("Country", geo.country, {
			node: h("span", {}, countryFlag(row.iso), geo.country),
			filter: filter("country"),
		}),
		field("Region", geo.region, { filter: filter("region") }),
		field("City", geo.city, { filter: filter("city") }),
		field("Timezone", geo.timezone),
		field("Coordinates", geo.hasLocation ? `${geo.latitude}, ${geo.longitude}` : "", { mono: true }),
	]);
}

function networkSection(row, withFilters) {
	const asn = row.entry.asn;
	if (!asn) {
		return null;
	}
	const network = asn.network;
	const route = network ? h("p", { class: "route", "aria-label": "Route" },
		h("b", { text: row.ip }), icon("right"), network.prefix, icon("right"), row.network) : null;
	return fieldsSection("Network", [
		field("ASN", row.network, { mono: true, filter: withFilters && ["network", row.network] }),
		field("Organization", asn.organization),
		field("Domain", asn.domain),
		field("Registry handle", asn.registryHandle, { mono: true }),
		field("ASN country", asn.country),
		field("Category", asn.category),
		field("Network role", asn.networkRole),
		field("Prefix", network?.prefix, { mono: true }),
		field("Range", network && `${network.firstIp} - ${network.lastIp}`, { mono: true }),
	], route);
}

function fieldsSection(title, fields, before = null) {
	return h("section", { class: "sec" }, h("h3", { class: "sub-h", text: title }), before,
		h("dl", { class: "fields" }, fields));
}

function field(name, value, { mono = false, node = null, filter = false } = {}) {
	if (!value) {
		return null;
	}
	const actions = [];
	if (filter) {
		const [key, filterValue] = filter;
		const on = state.filters[key].has(filterValue);
		const label = on ? `Stop filtering by ${value}` : `Show only ${value}`;
		actions.push(h("button", {
			class: "icon-btn",
			type: "button",
			"data-insp-focus": `filter:${key}:${filterValue}`,
			"aria-pressed": String(on),
			"aria-label": label,
			"data-tip": label,
			onclick: () => toggleFilter(key, filterValue),
		}, icon("filter")));
	}
	actions.push(copyButton(String(value), `Copy ${name.toLowerCase()}`));
	return h("div", { class: "field" },
		h("dt", { text: name }),
		h("dd", { class: mono && "mono" }, node || String(value)),
		h("div", { class: "field-acts" }, actions));
}

function contextSection(row) {
	const hits = contexts(row);
	if (hits.length === 0) {
		return null;
	}
	const shown = state.allContexts ? hits : hits.slice(0, CONTEXT_PREVIEW);
	return h("section", { class: "sec" },
		h("h3", { class: "sub-h", text: `In your input · ${plural(hits.length, "time")}` }),
		h("ol", { class: "ctx" }, shown.map((hit) => h("li", {},
			h("span", { class: "ln", text: hit.line }),
			h("span", { class: "tx" }, hit.before, h("mark", { text: hit.text }), hit.after)))),
		hits.length > CONTEXT_PREVIEW ? h("button", {
			class: "btn btn-quiet ctx-more",
			type: "button",
			"data-insp-focus": "ctx-more",
			text: state.allContexts ? "Show fewer" : `Show all ${fmt(hits.length)} lines`,
			onclick() {
				state.allContexts = !state.allContexts;
				renderInspector();
			},
		}) : null);
}

// Finds where the row's IP appears in the looked-up text. IPv6 is compared in canonical form,
// so "2001:DB8:0::1" in the text matches the "2001:db8::1" row.
function contexts(row) {
	const lookup = state.lookup;
	lookup.found ??= findIPs(lookup.text).map((item) => ({ ...item, ip: canonicalIP(item.ip) }));
	lookup.lineStarts ??= [0, ...[...lookup.text.matchAll(/\n/g)].map((match) => match.index + 1)];
	const text = lookup.text;
	return lookup.found.filter((item) => item.ip === row.ip).map(({ start, end }) => {
		const line = lastIndexAtMost(lookup.lineStarts, start);
		const lineStart = lookup.lineStarts[line];
		const lineEnd = line + 1 < lookup.lineStarts.length ? lookup.lineStarts[line + 1] - 1 : text.length;
		const from = Math.max(lineStart, start - 24);
		return {
			line: line + 1,
			before: (from > lineStart ? "…" : "") + text.slice(from, start),
			text: text.slice(start, end),
			after: text.slice(end, Math.min(lineEnd, end + 120)),
		};
	});
}

function lastIndexAtMost(sorted, value) {
	let low = 0;
	let high = sorted.length;
	while (low < high) {
		const middle = (low + high) >> 1;
		if (sorted[middle] <= value) {
			low = middle + 1;
		} else {
			high = middle;
		}
	}
	return low - 1;
}

function detailsText(row) {
	const entry = row.entry;
	const geo = entry.geo;
	const asn = entry.asn;
	const lines = [
		["IP", row.ip], ["Version", row.family], ["Kind", row.kind], ["Seen in input", `${row.seen}×`],
		["Flags", row.flags.join(", ")],
		["Special use", entry.specialUse && `${entry.specialUse.name} ${entry.specialUse.rfc}`],
		["High risk", entry.highRisk?.join("; ")], ["VPN provider", entry.vpnProvider],
		["Public proxy last seen", entry.publicProxyLastSeen],
		["Scanner", entry.scanner],
		["Crawler", entry.crawler],
		["Cloud", entry.cloud && cloudText(entry.cloud)],
		["Country", geo?.country], ["Region", geo?.region], ["City", geo?.city], ["Timezone", geo?.timezone],
		["Coordinates", geo?.hasLocation && `${geo.latitude}, ${geo.longitude}`],
		["ASN", row.network], ["Organization", asn?.organization], ["Domain", asn?.domain],
		["Registry handle", asn?.registryHandle], ["ASN country", asn?.country], ["Category", asn?.category],
		["Network role", asn?.networkRole], ["Prefix", asn?.network?.prefix],
		["Range", asn?.network && `${asn.network.firstIp} - ${asn.network.lastIp}`],
	];
	return lines.filter(([, value]) => value).map(([name, value]) => `${name}: ${value}`).join("\n");
}

// ---------- Keyboard ----------

function handleKeydown(event) {
	if (event.key === "Tab") {
		if (state.drawerOpen) {
			trapTab(event, composer);
		} else if (state.inspectorOpen && !desktop.matches) {
			trapTab(event, inspector);
		}
		return;
	}
	if (event.key === "Escape") {
		if (state.menu) {
			const { button } = menus.get(state.menu);
			closeMenu();
			button.focus();
		} else if (state.drawerOpen) {
			setDrawer(false);
		} else if (state.selected !== null || state.inspectorOpen) {
			closeInspector();
		}
		return;
	}
	const target = event.target;
	const typing = target.matches("input, textarea, select") || target.isContentEditable;
	const phase = document.body.dataset.phase;
	if (phase !== "results" || state.drawerOpen || state.menu || typing || event.ctrlKey || event.metaKey
		|| event.altKey) {
		return;
	}
	const onRow = target.closest("tr[data-index]");
	const key = event.key.length === 1 ? event.key.toLowerCase() : event.key;
	const inspecting = state.inspectorOpen && !desktop.matches;
	if ((key === "ArrowDown" && onRow) || (key === "j" && !inspecting)) {
		event.preventDefault();
		moveSelection(1);
	} else if ((key === "ArrowUp" && onRow) || (key === "k" && !inspecting)) {
		event.preventDefault();
		moveSelection(-1);
	} else if ((key === "Home" || key === "End") && onRow) {
		event.preventDefault();
		select(state.visible.at(key === "Home" ? 0 : -1).index, { focusRow: true });
	} else if ((key === "Enter" || key === " ") && onRow === target) {
		event.preventDefault();
		select(Number(onRow.dataset.index));
	} else if (key === "/" && !inspecting) {
		event.preventDefault();
		searchInput.focus();
		searchInput.select();
	} else if (key === "c") {
		const row = rowByIndex(state.selected ?? (onRow ? Number(onRow.dataset.index) : null));
		if (row) {
			void copyWithToast(row.ip, `Copied ${row.ip}`, $(".row-copy", row.tr));
		}
	}
}

// ---------- Recent lookups ----------

// The start page lists recent lookups, opened share links included, once the person turns the list on.
// Each keeps only the IPs of the lookup, line by line; the rest of the text, lines without IPs, and share
// links themselves are never saved. Entries older than RECENT_MAX_AGE are deleted when the list is read.
function recentLookups() {
	const saved = readPreference(RECENT_KEY);
	if (saved === null) {
		return null;
	}
	const entries = JSON.parse(saved);
	const since = Date.now() - RECENT_MAX_AGE;
	const fresh = entries.filter((entry) => entry.at > since);
	if (fresh.length < entries.length) {
		savePreference(RECENT_KEY, JSON.stringify(fresh));
	}
	return fresh;
}

function saveRecent(ips, unique, shared = false) {
	const entries = recentLookups();
	if (entries === null || ips.length > RECENT_MAX_CHARS) {
		return;
	}
	// The same IPs again move their entry to the top. An opened share link keeps the entry's lines, since a
	// share carries one IP per line, in canonical form.
	const sequence = (text) => text.split(/\s/).map(canonicalIP).join(" ");
	const same = entries.find((entry) => sequence(entry.ips) === sequence(ips));
	const rest = entries.filter((entry) => entry !== same).slice(0, RECENT_LIMIT - 1);
	const entry = { ips: shared && same ? same.ips : ips, unique, at: Date.now() };
	savePreference(RECENT_KEY, JSON.stringify([entry, ...rest]));
}

// Turning the list on also clears it; turning it off deletes everything saved.
function setRecent(on) {
	if (!savePreference(RECENT_KEY, on ? "[]" : null)) {
		showToast("Browser storage is unavailable");
		return;
	}
	renderRecent();
	$("[data-recent-toggle]", recentNode).focus();
}

function renderRecent() {
	const entries = recentLookups();
	const action = (text, onclick, toggle) => h("button", {
		class: "btn btn-quiet", type: "button", "data-recent-toggle": toggle, text, onclick,
	});
	const shown = state.allRecent ? entries : entries?.slice(0, RECENT_PREVIEW);
	const list = shown?.length > 0 && h("ul", { class: "recent-list" }, shown.map((entry) => h("li", {},
		h("button", {
			class: "recent-item",
			type: "button",
			onclick() {
				replaceDraft(entry.ips);
				void submitLookup();
			},
		},
		h("span", { class: "recent-ips mono", text: entry.ips.split("\n", 1)[0] }),
		h("span", {
			class: "recent-meta",
			text: `${plural(entry.unique, "unique IP")} · ${recentTime.format(entry.at)}`,
		})))));
	fill(recentNode,
		h("div", { class: "recent-head" },
			h("h2", { class: "h", id: "recent-title", text: "Recent lookups" }),
			list && action("Clear", () => setRecent(true)),
			action(entries ? "Turn off" : "Turn on", () => setRecent(!entries), true)),
		list || h("p", {
			class: "recent-note",
			text: entries
				? "Your lookups will appear here. Only their IPs are saved, in this browser."
				: "Off. When on, the IPs of your lookups are saved in this browser.",
		}),
		entries?.length > RECENT_PREVIEW && h("button", {
			class: "btn btn-quiet recent-more",
			type: "button",
			text: state.allRecent ? "Show fewer" : `Show all ${entries.length}`,
			onclick() {
				state.allRecent = !state.allRecent;
				renderRecent();
			},
		}));
}

// The IPs on each line of the text that has any, in order and separated by spaces.
function ipLines(text, found) {
	const lines = new Map();
	for (const { ip, start } of found) {
		const line = text.lastIndexOf("\n", start);
		lines.set(line, lines.has(line) ? `${lines.get(line)} ${ip}` : ip);
	}
	return [...lines.values()].join("\n");
}

// ---------- Preferences ----------

function overviewPreferred() {
	return readPreference(OVERVIEW_KEY) !== "closed";
}

function overviewHeightPreferred() {
	const saved = Number(readPreference(OVERVIEW_HEIGHT_KEY));
	return Number.isFinite(saved) && saved > 121 ? Math.round(saved) : null;
}

function overviewGeoPreferred() {
	const saved = new Set((readPreference(OVERVIEW_GEO_KEY) || "").split(","));
	return { regions: saved.has("regions"), cities: saved.has("cities") };
}

function readPreference(key) {
	try {
		return localStorage.getItem(key);
	} catch {
		return null;
	}
}

function savePreference(key, value) {
	try {
		if (value === null) {
			localStorage.removeItem(key);
		} else {
			localStorage.setItem(key, value);
		}
		return true;
	} catch {
		return false;
	}
}

function toggleTheme() {
	const root = document.documentElement;
	const dark = !(root.dataset.theme ? root.dataset.theme === "dark" : systemDark.matches);
	if (dark === systemDark.matches) {
		delete root.dataset.theme;
	} else {
		root.dataset.theme = dark ? "dark" : "light";
	}
	savePreference(THEME_KEY, root.dataset.theme ?? null);
}

// ---------- Copying ----------

async function writeClipboard(text) {
	if (navigator.clipboard) {
		await navigator.clipboard.writeText(text);
		return;
	}
	// The Clipboard API is missing on plain HTTP, except on localhost.
	const node = h("textarea", { readonly: true });
	node.value = text;
	node.style.position = "fixed";
	node.style.opacity = "0";
	document.body.appendChild(node);
	node.select();
	const copied = document.execCommand("copy");
	node.remove();
	if (!copied) {
		throw new Error("Copying failed.");
	}
}

async function copyWithToast(text, message, button = null) {
	try {
		await writeClipboard(text);
	} catch (err) {
		showToast(err.message);
		return;
	}
	showToast(message);
	if (button) {
		button.dataset.done = "";
		window.setTimeout(() => delete button.dataset.done, 1400);
	}
}

function showToast(message) {
	toast.textContent = message;
	toast.dataset.show = "";
	window.clearTimeout(state.toastTimer);
	state.toastTimer = window.setTimeout(() => delete toast.dataset.show, 1800);
}

// ---------- Tooltip ----------

// One tooltip for the whole page: hover, keyboard focus, or a tap shows an element's data-tip. Elements
// marked data-tip-clip only show it while their text is cut off. A flag's definition carries the flag's
// name and opens beside it, toward the middle of the screen; other tips, and flags with no room at
// either side, open below or above.
let tipTarget = null;
let tipTimer = 0;

function showTip(target, delay = 0) {
	window.clearTimeout(tipTimer);
	tipTarget?.removeAttribute("aria-describedby");
	tipTarget = target;
	if (!target || (target.hasAttribute("data-tip-clip") && !isClipped(target))) {
		tip.hidden = true;
		return;
	}
	tipTimer = window.setTimeout(() => {
		const flag = target.dataset.tipFlag;
		if (flag) {
			tip.dataset.fam = target.dataset.fam;
			tip.replaceChildren(h("strong", { class: "tip-flag", text: flag }),
				h("span", { class: "tip-text", text: target.dataset.tip }));
		} else {
			delete tip.dataset.fam;
			tip.textContent = target.dataset.tip;
		}
		tip.style.setProperty("--x", "0px");
		tip.hidden = false;
		target.setAttribute("aria-describedby", tip.id);
		const rect = target.getBoundingClientRect();
		const box = tip.getBoundingClientRect();
		const [width, height] = [window.innerWidth, window.innerHeight];
		const fitsRight = rect.right + 9 + box.width <= width - 8;
		const fitsLeft = rect.left - 9 - box.width >= 8;
		let side;
		if (flag && (fitsRight || fitsLeft)) {
			// The details panel is docked at the right edge, so its flags explain themselves to the left.
			const preferRight = !target.closest(".inspector") && rect.left + rect.width / 2 < width / 2;
			side = (preferRight ? fitsRight : !fitsLeft) ? "right" : "left";
			const left = side === "right" ? rect.right + 9 : rect.left - 9 - box.width;
			const top = Math.min(Math.max(8, rect.top + rect.height / 2 - 17), height - 8 - box.height);
			tip.style.setProperty("--x", `${left}px`);
			tip.style.setProperty("--y", `${top}px`);
			tip.style.setProperty("--arrow-y", `${rect.top + rect.height / 2 - top}px`);
		} else {
			side = rect.bottom + 6 + box.height <= height ? "below" : "above";
			const left = Math.min(Math.max(8, rect.left + (rect.width - box.width) / 2),
				width - 8 - box.width);
			const top = side === "below" ? rect.bottom + 6 : rect.top - 6 - box.height;
			tip.style.setProperty("--x", `${left}px`);
			tip.style.setProperty("--y", `${top}px`);
		}
		tip.dataset.side = side;
		if (!reducedMotion.matches) {
			tip.animate([{ opacity: 0, translate: TIP_SHIFT[side] }, { opacity: 1, translate: "0 0" }],
				{ duration: 160, easing: "cubic-bezier(0.16, 1, 0.3, 1)" });
		}
	}, delay);
}

function isClipped(root) {
	return [root, ...root.querySelectorAll("*")].some((node) => {
		return node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1;
	});
}

// ---------- IP addresses ----------

function ipv6Groups(ip) {
	const [head, tail = ""] = ip.split("::");
	const parse = (part) => {
		if (!part) {
			return [];
		}
		const pieces = part.split(":");
		const last = pieces.at(-1);
		if (!last.includes(".")) {
			return pieces.map((piece) => Number.parseInt(piece, 16));
		}
		const [a, b, c, d] = last.split(".").map(Number);
		return [...pieces.slice(0, -1).map((piece) => Number.parseInt(piece, 16)), a * 256 + b, c * 256 + d];
	};
	const headGroups = parse(head);
	const tailGroups = parse(tail);
	return [...headGroups, ...Array(8 - headGroups.length - tailGroups.length).fill(0), ...tailGroups];
}

function ipValue(ip) {
	if (!ip.includes(":")) {
		return ip.split(".").reduce((value, octet) => (value << 8n) + BigInt(octet), 0n);
	}
	return ipv6Groups(ip).reduce((value, group) => (value << 16n) + BigInt(group), 0n);
}

// Formats an IP the way Go's netip.Addr.String does, which is how the report spells it.
function canonicalIP(ip) {
	if (!ip.includes(":")) {
		return ip;
	}
	const groups = ipv6Groups(ip);
	if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
		const bytes = [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255];
		return `::ffff:${bytes.join(".")}`;
	}
	let best = { start: -1, length: 1 };
	for (let start = 0; start < 8; start++) {
		let end = start;
		while (end < 8 && groups[end] === 0) {
			end++;
		}
		if (end - start > best.length) {
			best = { start, length: end - start };
		}
	}
	const hex = groups.map((group) => group.toString(16));
	if (best.start === -1) {
		return hex.join(":");
	}
	return `${hex.slice(0, best.start).join(":")}::${hex.slice(best.start + best.length).join(":")}`;
}

// ---------- DOM helpers ----------

// Creates an element. Props become attributes, except class, text, and on* listeners.
// Inline styles are never set this way: the Content-Security-Policy blocks style attributes.
function h(tag, props = {}, ...children) {
	const node = document.createElement(tag);
	for (const [key, value] of Object.entries(props)) {
		if (value === false || value === null || value === undefined) {
			continue;
		}
		if (key === "class") {
			node.className = value;
		} else if (key === "text") {
			node.textContent = value;
		} else if (key.startsWith("on")) {
			node.addEventListener(key.slice(2), value);
		} else {
			node.setAttribute(key, value === true ? "" : value);
		}
	}
	node.append(...present(children));
	return node;
}

function fill(node, ...children) {
	node.replaceChildren(...present(children));
}

// Null and false mark optional parts that are left out.
function present(children) {
	return children.flat(Infinity).filter((child) => child !== null && child !== false);
}

function icon(name, extra = "") {
	const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
	svg.setAttribute("class", extra ? `i ${extra}` : "i");
	svg.setAttribute("aria-hidden", "true");
	const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
	use.setAttribute("href", `#i-${name}`);
	svg.append(use);
	return svg;
}

function iconButton(name, label, onclick, disabled = false, className = "") {
	return h("button", {
		class: `icon-btn ${className}`.trim(),
		type: "button",
		"aria-label": label,
		"data-tip": label,
		disabled,
		onclick,
	}, icon(name));
}

function copyButton(text, label) {
	return iconButton("copy", label, (event) => {
		event.stopPropagation();
		void copyWithToast(text, `Copied ${text}`, event.currentTarget);
	});
}

function tagAttrs(tag) {
	const { fam, tier, about } = TAGS.get(tag);
	return { "data-fam": fam, "data-tier": tier, "data-tip": about, "data-tip-flag": tag };
}

function tagLabel(tag) {
	return h("span", { ...tagAttrs(tag), class: "lbl", text: tag });
}

function countryFlag(iso) {
	const code = iso.toLowerCase();
	if (!/^[a-z]{2}$/.test(code)) {
		return null;
	}
	return h("img", {
		class: "cc", src: `/static/flags/4x3/${code}.svg`, alt: "", width: "18", height: "14",
	});
}

function fmt(count) {
	return count.toLocaleString("en-US");
}

function plural(count, singular) {
	return `${fmt(count)} ${count === 1 ? singular : `${singular}s`}`;
}

function formatBytes(bytes) {
	return bytes < 1024 ? `${bytes} B` : `${Math.ceil(bytes / 1024)} KiB`;
}
