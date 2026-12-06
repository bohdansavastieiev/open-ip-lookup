import { extractIPs } from "./ipinput.js";

const IP_KIND = Object.freeze({
	routable: "Routable",
	specialUse: "Special Use",
	unallocated: "Unallocated",
});

const SORT_DIRECTION = Object.freeze({
	asc: "asc",
	desc: "desc",
});

const TABLE_MODE = Object.freeze({
	copy: "copy",
	details: "details",
});

const TABLE_MODE_COOKIE = "open_ip_lookup_table_mode";
const SANCTIONS_NOTICE_COOKIE = "open_ip_lookup_sanctions_notice_seen";

const TABLE_COLUMNS = Object.freeze([
	{ key: "ip", label: "IP" },
	{ key: "occurrences", label: "Input" },
	{ key: "country", label: "Country" },
	{ key: "region", label: "Region" },
	{ key: "city", label: "City" },
	{ key: "asn", label: "ASN" },
	{ key: "organization", label: "Organization" },
	{ key: "flags", label: "Flags" },
]);

const FLAG_FILTER_KEY = "__flags";
const FILTER_MENU_CLOSE_DELAY_MS = 150;
const SANCTIONS_FLAGS = Object.freeze(["OFAC", "Possible OFAC", "Sanctioned Country"]);
const SANCTIONS_NOTICE_FLAGS = Object.freeze([
	["OFAC", "Cuba, Iran, North Korea, Crimea, and the so-called DNR and LNR."],
	["Possible OFAC", "May be in one of those regions, including other occupied parts of Ukraine."],
	["Sanctioned Country", "Russia, Belarus, Venezuela, and Burma."],
]);

const FILTER_GROUPS = Object.freeze([
	{ key: "family", label: "IP version" },
	{ key: "kind", label: "Kind" },
	{ key: "country", label: "Country" },
	{ key: "region", label: "Region" },
	{ key: "city", label: "City" },
	{ key: "asn", label: "ASN" },
	{ key: "organization", label: "Organization" },
]);

const form = document.querySelector("[data-lookup-form]");
const inputNode = document.querySelector("[data-lookup-input]");
const inputSizeNode = document.querySelector("[data-input-size]");
const statusNode = document.querySelector("[data-lookup-status]");
const controlsNode = document.querySelector("[data-lookup-controls]");
const resultsNode = document.querySelector("[data-lookup-results]");
const submitButton = document.querySelector("[data-submit-button]");
const textEncoder = new TextEncoder();
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const scrollToLookupButton = renderScrollToLookupButton();

const state = {
	mode: "client",
	report: null,
	rows: [],
	sort: null,
	filters: new Map(),
	flagFilters: new Set(),
	expandedRows: new Set(),
	tableMode: readTableModeCookie(),
	openFilterKey: null,
	filterMenuCloseTimer: null,
	isBusy: false,
	isSharing: false,
	copyMessageReset: null,
	extractedInput: null,
	extractedIPs: "",
	lastLookupInput: null,
	lastLookupBody: null,
	lastLookupReport: null,
	shareLookupBody: null,
	sharePath: null,
	sharedLookupInput: null,
	shareButtonReset: null,
};

document.body.appendChild(scrollToLookupButton);
if (document.body.dataset.sanctionsNotice !== undefined && !hasSanctionsNoticeCookie()) {
	document.body.appendChild(renderSanctionsNotice());
}

form.addEventListener("submit", handleLookupSubmit);
inputNode.addEventListener("input", updateFormState);
controlsNode.addEventListener("change", handleControlsChange);
controlsNode.addEventListener("click", handleControlsClick);
controlsNode.addEventListener("pointerover", handleControlsPointerOver);
controlsNode.addEventListener("pointerout", handleControlsPointerOut);
resultsNode.addEventListener("click", handleResultsClick);
scrollToLookupButton.addEventListener("click", handleScrollToLookupClick);
document.addEventListener("click", handleDocumentClick);
window.addEventListener("scroll", updateScrollToLookupButton, { passive: true });
window.addEventListener("resize", updateScrollToLookupButton);
window.addEventListener("hashchange", handleHashChange);

const initialShareBearer = sharedBearerFromHash();
if (!initialShareBearer) {
	clearLookupInput();
}
renderInitialState(initialShareBearer ? "Loading shared lookup..." : "Loading your IP information...");
if (initialShareBearer) {
	loadSharedLookup(initialShareBearer);
} else {
	loadClientIPReport();
}
updateFormState();

async function handleLookupSubmit(event) {
	event.preventDefault();

	if (inputNode.value.trim() === "") {
		showError("Enter IPs or text containing IPs.");
		inputNode.focus();
		return;
	}

	const input = inputNode.value;
	const body = encodedLookupBody(input);
	const maxBodyBytes = maxLookupBodyBytes();
	if (byteLength(body) > maxBodyBytes) {
		showError(`Input is too large. Limit: ${formatBytes(maxBodyBytes)}.`);
		return;
	}
	if (matchesLastLookup(input, body)) {
		hideStatus();
		scrollToLookupOutput();
		return;
	}

	state.mode = "lookup";
	const shouldClearHash = shouldClearSharedHash(input);
	setBusy(true);
	hideStatus();
	try {
		const report = await lookup(body);
		rememberLookup(input, body, report);
		loadReport(report);
		renderApp();
		if (shouldClearHash) {
			clearSharedHash();
		}
		hideStatus();
		scrollToLookupOutput();
	} catch (err) {
		showError(err.message);
	} finally {
		setBusy(false);
	}
}

async function handleShareClick() {
	if (!canShareLookup()) {
		return;
	}

	let copied = false;
	const shouldCreate = state.shareLookupBody !== state.lastLookupBody;
	const shareBody = shouldCreate ? encodedShareBody(state.lastLookupInput) : "";
	if (shouldCreate && byteLength(shareBody) > maxLookupBodyBytes()) {
		showError(`Input is too large. Limit: ${formatBytes(maxLookupBodyBytes())}.`);
		return;
	}

	setSharing(true);
	hideStatus();
	try {
		if (shouldCreate) {
			const created = await createShare(shareBody);
			rememberShare(state.lastLookupBody, created.path);
		}
		await copySharePath(state.sharePath);
		copied = true;
	} catch (err) {
		showError(err.message);
	} finally {
		setSharing(false);
		if (copied) {
			showShareCopied();
		}
	}
}

async function loadSharedLookup(bearer) {
	state.mode = "share";
	clearLookupInput();
	setBusy(true);
	hideStatus();
	try {
		const shared = await resolveShare(bearer);
		inputNode.value = shared.input;
		const body = encodedLookupBody(inputNode.value);
		if (byteLength(body) > maxLookupBodyBytes()) {
			throw new Error(`Shared lookup is too large. Limit: ${formatBytes(maxLookupBodyBytes())}.`);
		}

		const report = await lookup(body);
		rememberLookup(shared.input, body, report);
		rememberShare(body, sharePathForBearer(bearer));
		state.sharedLookupInput = shared.input;
		loadReport(report);
		renderApp();
		hideStatus();
		scrollToLookupOutput();
	} catch (err) {
		clearSharedHash();
		showError(`Shared lookup unavailable. ${err.message}`);
		renderSharedLookupError(err.message);
	} finally {
		setBusy(false);
	}
}

async function loadClientIPReport() {
	try {
		const info = await clientIPLookup();
		if (state.mode !== "client") {
			return;
		}

		loadClientIPInfo(info);
		renderClientIPReport();
	} catch (err) {
		if (state.mode !== "client") {
			return;
		}
		renderClientIPError(err.message);
	}
}

function handleHashChange() {
	const bearer = sharedBearerFromHash();
	if (!bearer) {
		return;
	}
	renderInitialState("Loading shared lookup...");
	loadSharedLookup(bearer);
}

function handleControlsChange(event) {
	const filterValue = event.target.dataset.filterValue;
	if (filterValue !== undefined) {
		toggleFilterValue(
			event.target.dataset.filterKey,
			filterValue,
			event.target.checked,
		);
		return;
	}

	const flagValue = event.target.dataset.flagFilter;
	if (flagValue !== undefined) {
		toggleFlagFilter(flagValue, event.target.checked);
		return;
	}

	if (event.target.dataset.sanctionsFilter !== undefined) {
		toggleSanctionsFilter(event.target.checked);
	}
}

function handleControlsClick(event) {
	const clearFiltersButton = event.target.closest("[data-clear-filters]");
	if (clearFiltersButton) {
		clearFilters();
		return;
	}

	const clearFilterButton = event.target.closest("[data-clear-filter]");
	if (clearFilterButton) {
		clearFilter(clearFilterButton.dataset.clearFilter);
		return;
	}

	const clearFilterValueButton = event.target.closest("[data-clear-filter-value]");
	if (clearFilterValueButton) {
		clearFilterValue(
			clearFilterValueButton.dataset.clearFilterValue,
			clearFilterValueButton.dataset.value,
		);
		return;
	}

	const clearFlagValueButton = event.target.closest("[data-clear-flag-value]");
	if (clearFlagValueButton) {
		clearFlagValue(clearFlagValueButton.dataset.clearFlagValue);
		return;
	}

	const filterButton = event.target.closest("[data-filter-menu]");
	if (filterButton) {
		const key = filterButton.dataset.filterMenu;
		// A mouse opens the menu on hover, so its click must not close it again.
		if (event.pointerType !== "mouse" || state.openFilterKey !== key) {
			toggleFilterMenu(key);
		}
		return;
	}
}

function handleControlsPointerOver(event) {
	const shell = event.target.closest("[data-menu-shell]");
	if (event.pointerType !== "mouse" || !shell) {
		return;
	}
	clearTimeout(state.filterMenuCloseTimer);
	if (state.openFilterKey !== shell.dataset.menuShell) {
		setOpenFilterMenu(shell.dataset.menuShell);
	}
}

// The delay lets the pointer cross the gap between a filter button and its menu.
function handleControlsPointerOut(event) {
	const shell = event.target.closest("[data-menu-shell]");
	if (event.pointerType !== "mouse" || !shell || shell.contains(event.relatedTarget)) {
		return;
	}
	state.filterMenuCloseTimer = setTimeout(() => setOpenFilterMenu(null), FILTER_MENU_CLOSE_DELAY_MS);
}

function handleDocumentClick(event) {
	if (!state.openFilterKey || event.target.closest("[data-menu-shell]")) {
		return;
	}
	setOpenFilterMenu(null);
}

function handleResultsClick(event) {
	const shareButton = event.target.closest("[data-share-button]");
	if (shareButton) {
		void handleShareClick();
		return;
	}

	const tableModeButton = event.target.closest("[data-table-mode-button]");
	if (tableModeButton) {
		toggleTableMode();
		return;
	}

	const sortButton = event.target.closest("[data-sort-key]");
	if (sortButton) {
		cycleSort(sortButton.dataset.sortKey);
		return;
	}

	if (state.tableMode === TABLE_MODE.copy) {
		const copyCell = event.target.closest("td[data-copy-value]");
		if (copyCell) {
			void copyCellValue(copyCell);
		}
		return;
	}

	const row = event.target.closest("[data-expand-row]");
	if (row && isResultRowToggleTarget(event.target, row)) {
		toggleExpandedRow(Number(row.dataset.expandRow));
	}
}

function handleScrollToLookupClick() {
	form.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
}

function isResultRowToggleTarget(target, row) {
	if (target.closest("[data-row-content]")) {
		return false;
	}

	const cell = target.closest("td");
	return cell?.parentElement === row;
}

function encodedLookupBody(input) {
	return new URLSearchParams({ input: lookupIPs(input) }).toString();
}

function clearLookupInput() {
	inputNode.value = "";
}

function encodedShareBody(input) {
	return JSON.stringify({ input: lookupIPs(input) });
}

// Every input event needs the IPs several times, and extracting them from a large paste is slow.
function lookupIPs(input) {
	if (input !== state.extractedInput) {
		state.extractedInput = input;
		state.extractedIPs = extractIPs(input).join("\n");
	}
	return state.extractedIPs;
}

function matchesLastLookup(input, body) {
	return input === state.lastLookupInput && body === state.lastLookupBody;
}

function rememberLookup(input, body, report) {
	state.lastLookupInput = input;
	state.lastLookupBody = body;
	state.lastLookupReport = report;
}

function rememberShare(body, path) {
	state.shareLookupBody = body;
	state.sharePath = path;
}

function byteLength(value) {
	return textEncoder.encode(value).length;
}

function maxLookupBodyBytes() {
	return Number(form.dataset.maxBodyBytes);
}

async function lookup(body) {
	const response = await fetch(form.action, {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
		body,
	});

	if (!response.ok) {
		throw new Error(await responseErrorMessage(response));
	}

	return response.json();
}

async function createShare(body) {
	const response = await fetch("/api/shares", {
		method: "POST",
		headers: { "Content-Type": "application/json", Accept: "application/json" },
		body,
	});

	if (!response.ok) {
		throw new Error(await responseErrorMessage(response));
	}

	return response.json();
}

async function resolveShare(bearer) {
	const response = await fetch("/api/shares/resolve", {
		method: "POST",
		headers: { "Content-Type": "application/json", Accept: "application/json" },
		body: JSON.stringify({ bearer }),
	});

	if (!response.ok) {
		throw new Error(await responseErrorMessage(response));
	}

	return response.json();
}

async function clientIPLookup() {
	const response = await fetch("/api/client-ip", {
		headers: { Accept: "application/json" },
	});

	if (!response.ok) {
		throw new Error(await responseErrorMessage(response));
	}

	return response.json();
}

async function responseErrorMessage(response) {
	const fallback = `Request failed with status ${response.status}.`;
	if (!response.headers.get("Content-Type")?.includes("application/json")) {
		return fallback;
	}

	const data = await response.json();
	return data.error || fallback;
}

function loadReport(report) {
	state.report = report;
	state.rows = normalizeReport(report);
	resetResultInteractionState();
}

function loadClientIPInfo(info) {
	state.report = null;
	state.rows = [normalizeIPInfo(info, 0)];
	resetResultInteractionState();
}

function resetResultInteractionState() {
	state.sort = null;
	state.filters = new Map();
	state.flagFilters = new Set();
	state.expandedRows = new Set();
	state.openFilterKey = null;
	clearCellCopyMessage();
}

function readTableModeCookie() {
	const cookie = document.cookie
		.split("; ")
		.find((item) => item.startsWith(`${TABLE_MODE_COOKIE}=`));
	const mode = cookie?.slice(TABLE_MODE_COOKIE.length + 1);
	return isTableMode(mode) ? mode : TABLE_MODE.details;
}

function writeTableModeCookie(mode) {
	const maxAge = 60 * 60 * 24 * 365;
	document.cookie = `${TABLE_MODE_COOKIE}=${mode}; Max-Age=${maxAge}; Path=/; SameSite=Lax`;
}

function isTableMode(mode) {
	return Object.values(TABLE_MODE).includes(mode);
}

function normalizeReport(report) {
	return report.entries.map((entry, index) => normalizeReportEntry(entry, index));
}

function normalizeReportEntry(entry, index) {
	const row = normalizeIPInfo(entry, index);
	row.occurrences = entry.occurrences;
	return row;
}

function normalizeIPInfo(info, index) {
	const flags = info.flags || [];
	return {
		index,
		entry: info,
		ip: info.ip,
		ipSortKey: parseIPSortKey(info.ip),
		family: info.isIpv6 ? "IPv6" : "IPv4",
		kind: value(info.kind),
		country: value(info.geo?.country),
		countryIso: value(info.geo?.countryIso),
		region: value(info.geo?.region),
		city: value(info.geo?.city),
		asn: asnLabel(info.asn),
		asnNumber: info.asn?.number || 0,
		organization: value(info.asn?.organization),
		flags,
		flagSet: new Set(flags),
	};
}

function asnLabel(asn) {
	if (!asn?.number) {
		return "";
	}
	return `AS${asn.number}`;
}

function value(raw) {
	return raw || "";
}

function parseIPSortKey(ip) {
	if (ip.includes(":")) {
		return { family: 6, value: parseIPv6(ip) };
	}
	return { family: 4, value: parseIPv4(ip) };
}

function parseIPv4(ip) {
	return ip.split(".").reduce((value, octet) => {
		return (value << 8n) + BigInt(Number(octet));
	}, 0n);
}

function parseIPv6(ip) {
	const [head, tail = ""] = ip.split("::");
	const headParts = parseIPv6Part(head);
	const tailParts = parseIPv6Part(tail);
	const missingParts = 8 - headParts.length - tailParts.length;
	const parts = headParts.concat(Array(missingParts).fill(0), tailParts);

	return parts.reduce((value, part) => {
		return (value << 16n) + BigInt(part);
	}, 0n);
}

function parseIPv6Part(part) {
	if (!part) {
		return [];
	}

	const pieces = part.split(":");
	const last = pieces[pieces.length - 1];
	if (!last.includes(".")) {
		return pieces.map((piece) => Number.parseInt(piece, 16));
	}

	return pieces.slice(0, -1).map((piece) => Number.parseInt(piece, 16))
		.concat(parseIPv4Hextets(last));
}

function parseIPv4Hextets(ip) {
	const value = parseIPv4(ip);
	return [
		Number((value >> 16n) & 0xffffn),
		Number(value & 0xffffn),
	];
}

function renderInitialState(title = "Loading your IP information...") {
	hideStatus();
	controlsNode.hidden = true;
	resultsNode.className = "results-min-height";
	resultsNode.replaceChildren(emptyState(title, "", "quiet"));
	updateScrollToLookupButton();
}

function renderSharedLookupError(message) {
	controlsNode.replaceChildren();
	controlsNode.hidden = true;
	resultsNode.className = "results-min-height";
	resultsNode.replaceChildren(emptyState(
		"Shared lookup unavailable",
		`${message} Paste IPs to start a new lookup.`,
	));
	updateScrollToLookupButton();
}

function renderClientIPReport() {
	controlsNode.replaceChildren();
	controlsNode.hidden = true;
	resultsNode.replaceChildren();
	resultsNode.className = "results-min-height";
	updateScrollToLookupButton();

	const row = state.rows[0];
	if (!row) {
		resultsNode.appendChild(emptyState(
			"Your IP information is unavailable",
			"The server could not detect a valid IP address for this request.",
		));
		return;
	}

	resultsNode.appendChild(renderClientIPCard(row));
}

function renderClientIPError(message) {
	controlsNode.replaceChildren();
	controlsNode.hidden = true;
	resultsNode.className = "results-min-height";
	resultsNode.replaceChildren(emptyState(
		"Your IP information is unavailable",
		`${message} Bulk lookup is still available.`,
	));
	updateScrollToLookupButton();
}

function renderClientIPCard(row) {
	const card = document.createElement("article");
	card.className = "client-ip-card";
	card.appendChild(renderClientIPHeader(row));

	const details = renderClientIPDetails(row);
	if (details) {
		card.appendChild(details);
	}
	return card;
}

function renderClientIPHeader(row) {
	const header = document.createElement("header");
	header.className = "client-ip-header";

	const copy = document.createElement("div");
	copy.className = "client-ip-copy";

	const label = document.createElement("p");
	label.className = "client-ip-label";
	label.textContent = "Your IP address";

	const address = document.createElement("h2");
	address.className = "client-ip-address";
	address.textContent = row.ip;

	const line = document.createElement("div");
	line.className = "client-ip-main-line";
	line.appendChild(address);

	const flags = renderClientIPFlags(row.flags);
	if (flags) {
		line.appendChild(flags);
	}
	if (row.kind !== IP_KIND.routable) {
		line.appendChild(renderClientIPKind(row.kind));
	}

	copy.append(label, line, renderClientIPMeta(row));
	header.appendChild(copy);
	return header;
}

function renderClientIPMeta(row) {
	const meta = document.createElement("p");
	meta.className = "client-ip-meta";
	meta.textContent = row.family;
	return meta;
}

function renderClientIPKind(kind) {
	const wrapper = document.createElement("div");
	wrapper.className = "client-ip-kind";
	wrapper.appendChild(kindBadge(kind));
	return wrapper;
}

function renderClientIPFlags(flags) {
	if (flags.length === 0) {
		return null;
	}

	const wrapper = document.createElement("div");
	wrapper.className = "client-ip-flags";

	const list = document.createElement("div");
	list.className = "flag-list";
	for (const flag of flags) {
		list.appendChild(flagBadge(flag));
	}

	wrapper.appendChild(list);
	return wrapper;
}

function renderClientIPDetails(row) {
	const groups = clientIPGroups(row);
	if (groups.length === 0) {
		return null;
	}

	const details = document.createElement("div");
	details.className = "client-ip-details";

	const grid = document.createElement("div");
	grid.className = "client-ip-section-grid";
	for (const group of groups) {
		grid.appendChild(renderDetailGroup(group));
	}
	details.appendChild(grid);
	return details;
}

function clientIPGroups(row) {
	const entry = row.entry;
	const groups = [];
	const nonRoutableGroup = clientIPNonRoutableGroup(row);
	if (nonRoutableGroup) {
		groups.push(nonRoutableGroup);
	}

	if (hasLocationDetail(row)) {
		groups.push(detailGroup("Location", [
			detailPair("Country", countryDetail(row)),
			detailPair("Region", valueOrDash(row.region)),
			detailPair("City", valueOrDash(row.city)),
			detailPair("Timezone", entry.geo?.timezone),
			detailPair("Coordinates", coordinates(entry.geo)),
		]));
	}

	groups.push(detailGroup("Network", [
		detailPair("ASN", row.asn),
		detailPair("Organization", row.organization),
		detailPair("Domain", entry.asn?.domain),
		detailPair("Registry handle", entry.asn?.registryHandle),
		detailPair("ASN country", entry.asn?.country),
		detailPair("Category", entry.asn?.category),
		detailPair("Network role", entry.asn?.networkRole),
		detailPair("Network prefix", entry.asn?.network?.prefix),
		detailPair("Network range", networkRange(entry.asn?.network)),
	]));

	groups.push(detailGroup("Signals", providerSignalPairs(row)));
	return groups.filter((group) => group.pairs.length > 0);
}

function clientIPNonRoutableGroup(row) {
	const entry = row.entry;
	if (row.kind === IP_KIND.routable) {
		return null;
	}
	if (entry.specialUse) {
		return detailGroup("Special use", [
			detailPair("Name", entry.specialUse.name),
			detailPair("RFC", entry.specialUse.rfc),
		]);
	}
	return detailGroup("Routing", [detailPair("Status", nonRoutableText(row))]);
}

function renderApp() {
	const filteredRows = filterRows(state.rows);
	const visibleRows = sortRows(filteredRows, state.sort);
	const scrollTop = window.scrollY;
	renderControls(state.rows);
	renderResults(visibleRows, filteredRows.length);
	keepScrollPosition(scrollTop);
}

// Filtering can make the page shorter than the current scroll position, and the browser would then
// scroll up and move the filters away from the pointer. Padding the results keeps the page in place.
function keepScrollPosition(scrollTop) {
	resultsNode.style.minHeight = "";
	const missingHeight = scrollTop + window.innerHeight - document.documentElement.scrollHeight;
	if (missingHeight > 0) {
		resultsNode.style.minHeight = `${resultsNode.offsetHeight + missingHeight}px`;
		window.scrollTo(0, scrollTop);
	}
}

function plural(count, singular) {
	return count === 1 ? singular : `${singular}s`;
}

function renderControls(rows) {
	controlsNode.replaceChildren();
	controlsNode.hidden = true;

	if (rows.length === 0) {
		return;
	}

	const filters = document.createElement("div");
	filters.className = "filter-list";
	filters.appendChild(renderSanctionsFilterToggle(isSanctionsFilterSelected()));

	for (const group of FILTER_GROUPS) {
		const options = filterOptions(rows, group.key);
		const selectedCount = state.filters.get(group.key)?.size || 0;
		if (options.length > 1 || selectedCount > 0) {
			filters.appendChild(renderFilterGroup(group, options));
		}
	}

	const flags = flagOptions(rows);
	if (hasUsefulFlagFilterOptions(rows) || state.flagFilters.size > 0) {
		filters.appendChild(renderFlagFilterGroup(flags));
	}

	const activeFilters = renderActiveFilters();

	if (filters.children.length === 0 && !activeFilters) {
		state.openFilterKey = null;
		return;
	}

	controlsNode.hidden = false;
	controlsNode.className = "controls-panel";
	controlsNode.appendChild(renderFilterHeader());

	if (filters.children.length > 0) {
		controlsNode.appendChild(filters);
	}

	if (activeFilters) {
		controlsNode.appendChild(activeFilters);
	}
}

function hasUsefulFlagFilterOptions(rows) {
	const flagSets = new Set();
	for (const row of rows) {
		if (!rowMatchesFiltersExcept(row, FLAG_FILTER_KEY)) {
			continue;
		}
		flagSets.add(flagSetKey(row));
		if (flagSets.size > 1) {
			return true;
		}
	}
	return false;
}

function flagSetKey(row) {
	return JSON.stringify(Array.from(row.flagSet).sort());
}

function renderFilterHeader() {
	const wrapper = document.createElement("div");
	wrapper.className = "filter-header";

	const heading = document.createElement("h2");
	heading.className = "section-heading";
	heading.textContent = "Filters";

	const activeFilters = activeFilterCount();
	const clearButton = document.createElement("button");
	clearButton.type = "button";
	clearButton.className = "button-ghost";
	clearButton.textContent = `Clear filters${activeFilters ? ` (${activeFilters})` : ""}`;
	clearButton.dataset.clearFilters = "true";
	clearButton.disabled = activeFilters === 0;

	wrapper.append(heading, clearButton);
	return wrapper;
}

function renderActiveFilters() {
	const chips = activeFilterChips();
	if (chips.length === 0) {
		return null;
	}

	const wrapper = document.createElement("div");
	wrapper.className = "active-filters-panel";

	const list = document.createElement("div");
	list.className = "active-filters-list";
	for (const chip of chips) {
		list.appendChild(chip);
	}
	wrapper.appendChild(list);
	return wrapper;
}

function activeFilterChips() {
	const chips = [];
	for (const group of FILTER_GROUPS) {
		const values = state.filters.get(group.key);
		if (!values) {
			continue;
		}
		for (const value of values) {
			chips.push(activeFilterChip(group.label, value, group.key));
		}
	}

	for (const flag of state.flagFilters) {
		chips.push(activeFlagChip(flag));
	}
	return chips;
}

function activeFilterChip(label, value, key) {
	const valueLabel = filterOptionLabel(value, label);
	const text = `${label}: ${valueLabel}`;
	const chip = chipShell(label, valueLabel);
	chip.appendChild(chipClearButton("data-clear-filter-value", key, value, `Remove ${text}`));
	return chip;
}

function activeFlagChip(flag) {
	const valueLabel = filterOptionLabel(flag, "Flags");
	const text = `Flags: ${valueLabel}`;
	const chip = chipShell("Flags", valueLabel);
	chip.appendChild(chipClearButton("data-clear-flag-value", flag, undefined, `Remove ${text}`));
	return chip;
}

function chipShell(label, valueLabel) {
	const chip = document.createElement("span");
	chip.className = "filter-chip";

	const labelSpan = document.createElement("span");
	labelSpan.textContent = `${label}:`;

	const valueSpan = document.createElement("span");
	valueSpan.className = "filter-chip-value";
	valueSpan.textContent = valueLabel;

	chip.append(labelSpan, valueSpan);
	return chip;
}

function chipClearButton(attr, key, value, ariaLabel = "Remove filter") {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "filter-chip-clear";
	button.setAttribute("aria-label", ariaLabel);
	button.textContent = "×";
	button.setAttribute(attr, key);
	if (value !== undefined) {
		button.dataset.value = value;
	}
	return button;
}

function renderFilterGroup(group, options) {
	const shell = filterShell(group.key);
	const selectedCount = state.filters.get(group.key)?.size || 0;
	shell.appendChild(filterTrigger(group.key, group.label, selectedCount));

	const list = document.createElement("div");
	list.className = "filter-menu";
	list.hidden = state.openFilterKey !== group.key;
	for (const item of options) {
		list.appendChild(renderFilterCheckbox(group.key, item, group.label));
	}

	shell.appendChild(list);
	return shell;
}

function filterShell(key) {
	const shell = document.createElement("div");
	shell.className = "menu-shell";
	shell.dataset.menuShell = key;
	return shell;
}

function filterTrigger(key, label, selectedCount) {
	const wrapper = document.createElement("div");
	wrapper.className = "filter-trigger";
	wrapper.dataset.selected = String(selectedCount > 0);
	wrapper.appendChild(filterButton(key, filterTriggerLabel(label, selectedCount), selectedCount));
	if (selectedCount > 0) {
		wrapper.appendChild(filterClearButton(key));
	}
	return wrapper;
}

function filterButton(key, label, selectedCount) {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "filter-button";
	button.dataset.filterMenu = key;
	button.textContent = label;
	button.setAttribute("aria-expanded", String(state.openFilterKey === key));
	if (selectedCount > 0) {
		button.dataset.hasClear = "true";
	}
	return button;
}

function filterTriggerLabel(label, selectedCount) {
	return selectedCount === 0 ? label : `${label} (${selectedCount})`;
}

function filterClearButton(key) {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "filter-clear";
	button.dataset.clearFilter = key;
	button.setAttribute("aria-label", "Clear filter");
	button.textContent = "×";
	return button;
}

function renderFilterCheckbox(key, item, groupLabel) {
	const checkbox = filterCheckbox(state.filters.get(key)?.has(item.value) || false);
	checkbox.dataset.filterKey = key;
	checkbox.dataset.filterValue = item.value;
	return filterOption(item, groupLabel, checkbox);
}

function renderFlagCheckbox(item) {
	const checkbox = filterCheckbox(state.flagFilters.has(item.value));
	checkbox.dataset.flagFilter = item.value;
	return filterOption(item, "Flags", checkbox);
}

function filterCheckbox(checked) {
	const checkbox = document.createElement("input");
	checkbox.type = "checkbox";
	checkbox.className = "filter-checkbox";
	checkbox.checked = checked;
	return checkbox;
}

function filterOption(item, groupLabel, checkbox) {
	const label = document.createElement("label");
	label.className = "filter-option";

	const left = document.createElement("span");
	left.className = "filter-option-left";

	const text = document.createElement("span");
	text.className = "filter-option-label";
	text.textContent = filterOptionLabel(item.value, groupLabel);
	if (item.value === "") {
		text.dataset.empty = "true";
	}

	const count = document.createElement("span");
	count.className = "filter-option-count";
	count.textContent = item.count.toLocaleString();

	left.append(checkbox, text);
	label.append(left, count);
	return label;
}

function renderFlagFilterGroup(flags) {
	const shell = filterShell(FLAG_FILTER_KEY);
	shell.appendChild(filterTrigger(FLAG_FILTER_KEY, "Flags", state.flagFilters.size));

	const list = document.createElement("div");
	list.className = "filter-menu";
	list.hidden = state.openFilterKey !== FLAG_FILTER_KEY;
	for (const item of flags) {
		list.appendChild(renderFlagCheckbox(item));
	}
	shell.appendChild(list);
	return shell;
}

function renderSanctionsFilterToggle(selected) {
	const label = document.createElement("label");
	label.className = "filter-trigger filter-toggle";
	label.dataset.selected = String(selected);

	const checkbox = filterCheckbox(selected);
	checkbox.dataset.sanctionsFilter = "true";

	const text = document.createElement("span");
	text.textContent = "Sanctioned only";

	label.append(checkbox, text);
	return label;
}

function isSanctionsFilterSelected() {
	return SANCTIONS_FLAGS.every((flag) => state.flagFilters.has(flag));
}

function renderResults(rows, visibleCount) {
	resultsNode.replaceChildren();
	resultsNode.className = "results-min-height";

	if (state.rows.length === 0) {
		resultsNode.appendChild(emptyState(
			"No IP addresses found",
			"No IPv4 or IPv6 addresses were found in the submitted text.",
		));
		updateScrollToLookupButton();
		return;
	}

	const wrapper = document.createElement("div");
	wrapper.className = "results-wrapper";
	wrapper.appendChild(renderResultsHeader(visibleCount));

	if (visibleCount === 0) {
		wrapper.appendChild(resultsEmptyMessage(
			"No rows match current filters",
			"Clear filters or choose different values to show results again.",
		));
		resultsNode.appendChild(wrapper);
		updateScrollToLookupButton();
		return;
	}

	const table = document.createElement("table");
	table.className = "results-table";
	table.dataset.tableMode = state.tableMode;
	table.append(
		renderTableColgroup(),
		renderTableHead(),
		renderTableBody(rows),
	);

	wrapper.appendChild(table);
	resultsNode.appendChild(wrapper);
	updateScrollToLookupButton();
}

function renderResultsHeader(visibleCount) {
	const header = document.createElement("div");
	header.className = "results-header";
	header.append(renderResultsStats(visibleCount), renderResultsActions());
	return header;
}

function renderResultsActions() {
	const actions = document.createElement("div");
	actions.className = "results-actions";
	actions.append(renderTableModeControl(), renderShareControl());
	return actions;
}

function renderTableModeControl() {
	const shell = document.createElement("div");
	shell.className = "table-mode-shell";
	shell.append(renderTableModeButton(), renderTableModeTooltip());
	return shell;
}

function renderTableModeButton() {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "table-mode-button";
	button.dataset.tableModeButton = "true";
	button.dataset.tableMode = state.tableMode;
	button.textContent = `Mode: ${tableModeLabel(state.tableMode)}`;
	const nextLabel = tableModeLabel(nextTableMode());
	button.setAttribute("aria-label", `Switch table to ${nextLabel} mode`);
	button.setAttribute("aria-describedby", "table-mode-help");
	return button;
}

function renderTableModeTooltip() {
	const tooltip = document.createElement("div");
	tooltip.id = "table-mode-help";
	tooltip.className = "table-mode-tooltip";
	tooltip.setAttribute("role", "tooltip");
	tooltip.append(
		tableModeTooltipLine("Row details", "Click a row to show extended information."),
		tableModeTooltipLine("Copy cells", "Click a table cell to copy its visible value."),
	);
	return tooltip;
}

function tableModeTooltipLine(label, text) {
	const line = document.createElement("p");
	line.textContent = `${label}: ${text}`;
	return line;
}

function renderShareControl() {
	const shell = document.createElement("div");
	shell.className = "share-shell";
	shell.append(renderShareButton(), renderShareTooltip());
	return shell;
}

function renderShareTooltip() {
	const tooltip = document.createElement("div");
	tooltip.id = "share-lookup-help";
	tooltip.className = "share-tooltip";
	tooltip.setAttribute("role", "tooltip");
	tooltip.textContent = [
		"Copy a link to the current lookup.",
		"Links expire after 7 days without visits.",
	].join(" ");
	return tooltip;
}

function renderShareButton() {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "button-ghost results-share-button";
	button.dataset.shareButton = "true";
	button.setAttribute("aria-describedby", "share-lookup-help");
	updateShareButton(button);
	return button;
}

function renderResultsStats(visibleCount) {
	const stats = state.report.stats;
	const list = document.createElement("dl");
	list.className = "results-stats";
	list.append(
		resultStat("Parsed", stats.total.toLocaleString()),
		resultStat("Unique", stats.unique.toLocaleString()),
	);

	const skipped = stats.unique - stats.reported;
	if (skipped > 0) {
		list.appendChild(resultStat("Skipped", skipped.toLocaleString()));
	}
	list.appendChild(resultStat("Showing", showingStatValue(visibleCount)));
	return list;
}

function renderScrollToLookupButton() {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "scroll-to-lookup-button";
	button.hidden = true;
	button.textContent = "Back to top";
	button.setAttribute("aria-label", "Back to top");
	return button;
}

function renderSanctionsNotice() {
	const notice = document.createElement("aside");
	notice.className = "notice-toast";
	notice.setAttribute("aria-labelledby", "sanctions-notice-title");
	const dismiss = () => {
		writeSanctionsNoticeCookie();
		notice.remove();
	};

	const header = document.createElement("div");
	header.className = "notice-toast-header";

	const title = document.createElement("h2");
	title.id = "sanctions-notice-title";
	title.className = "notice-toast-title";
	title.textContent = "Sanctions flags in results";

	const closeButton = document.createElement("button");
	closeButton.type = "button";
	closeButton.className = "notice-toast-close";
	closeButton.setAttribute("aria-label", "Dismiss");
	closeButton.textContent = "×";
	closeButton.addEventListener("click", dismiss);
	header.append(title, closeButton);

	const intro = document.createElement("p");
	intro.textContent = "Lookup results now mark IPs located in regions under US sanctions.";

	const flags = document.createElement("dl");
	flags.className = "notice-flag-list";
	for (const [flag, description] of SANCTIONS_NOTICE_FLAGS) {
		const term = document.createElement("dt");
		const badge = document.createElement("span");
		badge.className = "flag-badge";
		badge.textContent = flag;
		term.appendChild(badge);

		const definition = document.createElement("dd");
		definition.textContent = description;
		flags.append(term, definition);
	}

	const hint = document.createElement("p");
	hint.className = "notice-toast-hint";
	const filterName = document.createElement("span");
	filterName.className = "notice-filter-name";
	filterName.textContent = "Sanctioned only";
	hint.append("After a lookup, check ", filterName, " in Filters to show only these IPs.");

	const confirmButton = document.createElement("button");
	confirmButton.type = "button";
	confirmButton.className = "button-primary notice-toast-confirm";
	confirmButton.textContent = "Got it";
	confirmButton.addEventListener("click", dismiss);

	notice.append(header, intro, flags, hint, confirmButton);
	return notice;
}

function hasSanctionsNoticeCookie() {
	return document.cookie.split("; ").some((item) => item.startsWith(`${SANCTIONS_NOTICE_COOKIE}=`));
}

function writeSanctionsNoticeCookie() {
	const maxAge = 60 * 60 * 24 * 30;
	document.cookie = `${SANCTIONS_NOTICE_COOKIE}=1; Max-Age=${maxAge}; Path=/; SameSite=Lax`;
}

function resultStat(label, value) {
	const item = document.createElement("div");
	item.className = "results-stat";

	const dt = document.createElement("dt");
	dt.className = "results-stat-label";
	dt.textContent = label;

	const dd = document.createElement("dd");
	dd.className = "results-stat-value";
	dd.textContent = value;

	item.append(dt, dd);
	return item;
}

function showingStatValue(visibleCount) {
	const reported = state.report.stats.reported;
	if (activeFilterCount() > 0) {
		return `${visibleCount.toLocaleString()} / ${reported.toLocaleString()}`;
	}
	return visibleCount.toLocaleString();
}

function resultsEmptyMessage(title, message) {
	const wrapper = document.createElement("div");
	wrapper.className = "results-empty";

	const heading = document.createElement("h3");
	heading.className = "results-empty-title";
	heading.textContent = title;

	const p = document.createElement("p");
	p.className = "results-empty-message";
	p.textContent = message;

	wrapper.append(heading, p);
	return wrapper;
}

function renderTableColgroup() {
	const colgroup = document.createElement("colgroup");
	for (const column of TABLE_COLUMNS) {
		const col = document.createElement("col");
		col.className = `results-column-${column.key}`;
		colgroup.appendChild(col);
	}
	return colgroup;
}

function renderTableHead() {
	const head = document.createElement("thead");
	head.className = "results-head";

	const tr = document.createElement("tr");
	for (const column of TABLE_COLUMNS) {
		const th = document.createElement("th");
		th.scope = "col";
		th.className = "results-heading-cell";
		th.setAttribute("aria-sort", ariaSortValue(column.key));
		th.appendChild(sortHeaderButton(column));
		tr.appendChild(th);
	}

	head.appendChild(tr);
	return head;
}

function sortHeaderButton(column) {
	const button = document.createElement("button");
	button.type = "button";
	button.className = "sort-header-button";
	button.dataset.sortKey = column.key;
	button.dataset.active = String(state.sort?.key === column.key);
	button.textContent = `${column.label}${sortIndicator(column.key)}`;
	return button;
}

function ariaSortValue(key) {
	if (!state.sort || state.sort.key !== key) {
		return "none";
	}
	return state.sort.direction === SORT_DIRECTION.asc ? "ascending" : "descending";
}

function renderTableBody(rows) {
	const body = document.createElement("tbody");
	body.className = "results-body";

	for (const row of rows) {
		body.appendChild(renderSummaryRow(row));
		if (canExpandRow(row) && state.expandedRows.has(row.index)) {
			body.appendChild(renderDetailRow(row));
		}
	}

	return body;
}

function renderSummaryRow(row) {
	const tr = document.createElement("tr");
	tr.className = "result-row";
	if (canExpandRow(row)) {
		const expanded = state.expandedRows.has(row.index);
		tr.dataset.expandRow = String(row.index);
		tr.dataset.expanded = String(expanded);
		tr.setAttribute("aria-expanded", String(expanded));
	}
	tr.append(renderIpCell(row), occurrenceCell(row.occurrences));

	if (row.kind === IP_KIND.routable) {
		tr.append(
			countryCell(row),
			valueCell(row.region),
			valueCell(row.city),
			valueCell(row.asn),
			valueCell(row.organization),
			flagsCell(row.flags),
		);
	} else {
		tr.append(
			nodeCell(kindBadge(row.kind)),
			nonRoutableSummaryCell(row),
			flagsCell(row.flags, false),
		);
	}

	return tr;
}

function occurrenceCell(count) {
	const td = document.createElement("td");
	td.className = "result-cell";
	const text = `${count.toLocaleString()}x`;
	setCellCopyValue(td, text);

	const badge = document.createElement("span");
	badge.className = "occurrence-count result-row-text";
	badge.dataset.rowContent = "true";
	badge.dataset.repeated = String(count > 1);
	badge.textContent = text;

	td.appendChild(badge);
	return td;
}

function renderIpCell(row) {
	const td = document.createElement("td");
	td.className = "result-text-cell";
	setCellCopyValue(td, row.ip);

	const ip = resultRowText(row.ip);
	ip.classList.add("result-ip-address");

	td.appendChild(ip);
	return td;
}

function valueCell(value) {
	const td = document.createElement("td");
	if (!value) {
		td.className = "result-empty-cell";
		setCellCopyValue(td, "—");
		td.appendChild(resultRowText("—"));
		return td;
	}
	td.className = "result-text-cell";
	setCellCopyValue(td, value);
	td.appendChild(resultRowText(value));
	return td;
}

function resultRowText(value) {
	const span = document.createElement("span");
	span.className = "result-row-text";
	span.dataset.rowContent = "true";
	span.textContent = value || "—";
	return span;
}

function setCellCopyValue(td, value) {
	td.dataset.copyValue = value || "—";
}

function countryCell(row) {
	const value = countryValue(row, true);
	if (!value) {
		return valueCell("");
	}

	const td = document.createElement("td");
	td.className = "result-text-cell";
	setCellCopyValue(td, row.country);
	td.appendChild(value);
	return td;
}

function countryDetail(row) {
	return countryValue(row) || "—";
}

function countryValue(row, alignRowText = false) {
	if (!row.country) {
		return null;
	}

	const wrapper = document.createElement("span");
	wrapper.className = "country-value";
	wrapper.dataset.rowContent = "true";

	const flagPath = countryFlagPath(row.countryIso);
	if (flagPath) {
		wrapper.appendChild(countryFlag(flagPath));
	}

	const label = document.createElement("span");
	label.className = alignRowText ? "country-label result-row-text" : "country-label";
	label.textContent = row.country;
	wrapper.appendChild(label);
	return wrapper;
}

function countryFlag(flagPath) {
	const img = document.createElement("img");
	img.className = "country-flag";
	img.src = flagPath;
	img.alt = "";
	img.loading = "lazy";
	img.decoding = "async";
	return img;
}

function countryFlagPath(countryIso) {
	const code = countryIso.toLowerCase();
	if (!/^[a-z]{2}$/.test(code)) {
		return "";
	}
	return `/static/flags/4x3/${code}.svg`;
}

function nodeCell(node, copyValue = node.textContent) {
	const td = document.createElement("td");
	td.className = "result-cell";
	setCellCopyValue(td, copyValue);
	td.appendChild(node);
	return td;
}

function nonRoutableSummaryCell(row) {
	const td = document.createElement("td");
	td.className = "result-text-cell";
	td.colSpan = 4;
	setCellCopyValue(td, nonRoutableSummaryValue(row));

	const wrapper = document.createElement("span");
	wrapper.className = "non-routable-summary";
	wrapper.appendChild(resultRowText(nonRoutableText(row)));

	const rfc = row.entry.specialUse?.rfc;
	if (rfc) {
		const span = document.createElement("span");
		span.className = "result-row-text non-routable-rfc";
		span.textContent = rfc;
		wrapper.appendChild(span);
	}

	td.appendChild(wrapper);
	return td;
}

function nonRoutableSummaryValue(row) {
	const rfc = row.entry.specialUse?.rfc;
	return rfc ? `${nonRoutableText(row)} ${rfc}` : nonRoutableText(row);
}

function flagsCell(flags, showEmptyMarker = true) {
	const td = document.createElement("td");
	if (flags.length === 0) {
		td.className = "result-empty-cell";
		setCellCopyValue(td, "—");
		if (showEmptyMarker) {
			td.appendChild(resultRowText("—"));
		}
		return td;
	}
	td.className = "result-cell";
	setCellCopyValue(td, flags.join(", "));

	const list = document.createElement("div");
	list.className = "flag-list";
	list.dataset.rowContent = "true";
	for (const flag of flags) {
		list.appendChild(flagBadge(flag));
	}
	td.appendChild(list);
	return td;
}

function flagBadge(label) {
	const badge = document.createElement("span");
	badge.className = "flag-badge";
	badge.textContent = label;
	return badge;
}

function kindBadge(kind) {
	const badge = document.createElement("span");
	badge.className = "kind-badge";
	badge.dataset.kind = kind;
	badge.textContent = kind;
	return badge;
}

function nonRoutableText(row) {
	if (row.kind === IP_KIND.specialUse && row.entry.specialUse) {
		return row.entry.specialUse.name;
	}
	if (row.kind === IP_KIND.unallocated) {
		return "Not allocated for public routing.";
	}
	return "Address is not handled as common routable public IP space.";
}

function renderDetailRow(row) {
	const tr = document.createElement("tr");
	tr.className = "detail-row";
	tr.dataset.detailRow = String(row.index);

	const td = document.createElement("td");
	td.className = "detail-cell";
	td.colSpan = TABLE_COLUMNS.length;
	td.appendChild(renderDetails(row));

	tr.appendChild(td);
	return tr;
}

function isExpandable(row) {
	return row.kind === IP_KIND.routable;
}

function canExpandRow(row) {
	return state.tableMode === TABLE_MODE.details && isExpandable(row);
}

function renderDetails(row) {
	const groups = detailGroups(row);
	const grid = document.createElement("div");
	grid.className = "detail-grid";
	for (const group of groups) {
		grid.appendChild(renderDetailGroup(group));
	}

	return grid;
}

function renderDetailGroup(group) {
	const section = document.createElement("section");
	section.className = "detail-section";

	const heading = document.createElement("h3");
	heading.className = "detail-heading";
	heading.textContent = group.label;

	const list = document.createElement("dl");
	list.className = "detail-list";
	for (const pair of group.pairs) {
		if (pair.subheading) {
			list.appendChild(renderDetailSubheading(pair.subheading));
			continue;
		}
		list.appendChild(renderDetailPair(pair.label, pair.value));
	}

	section.append(heading, list);
	return section;
}

function renderDetailSubheading(label) {
	const heading = document.createElement("div");
	heading.className = "detail-subheading";
	heading.textContent = label;
	return heading;
}

function renderDetailPair(label, value) {
	const wrapper = document.createElement("div");
	wrapper.className = "detail-item";

	const dt = document.createElement("dt");
	dt.className = "detail-label";
	dt.textContent = label;

	const dd = document.createElement("dd");
	dd.className = "detail-value";
	if (value instanceof Node) {
		dd.appendChild(value);
	} else {
		dd.textContent = value;
	}

	wrapper.append(dt, dd);
	return wrapper;
}

function detailGroups(row) {
	const entry = row.entry;
	const groups = [detailGroup("General", [
		detailPair("Address", row.ip),
		detailPair("Version", row.family),
		detailPair("Kind", row.kind),
		detailPair("Input occurrences", occurrenceDetail(row.occurrences)),
		...signalDetails(row),
	])];

	if (hasLocationDetail(row)) {
		groups.push(detailGroup("Location", [
			detailPair("Country", countryDetail(row)),
			detailPair("Region", valueOrDash(row.region)),
			detailPair("City", valueOrDash(row.city)),
			detailPair("Timezone", entry.geo?.timezone),
			detailPair("Coordinates", coordinates(entry.geo)),
		]));
	}

	groups.push(detailGroup("Network", [
		detailPair("ASN", row.asn),
		detailPair("Organization", row.organization),
		detailPair("Domain", entry.asn?.domain),
		detailPair("Registry handle", entry.asn?.registryHandle),
		detailPair("ASN country", entry.asn?.country),
		detailPair("Category", entry.asn?.category),
		detailPair("Network role", entry.asn?.networkRole),
		detailPair("Network prefix", entry.asn?.network?.prefix),
		detailPair("Network range", networkRange(entry.asn?.network)),
	]));

	return groups.filter((group) => group.pairs.length > 0);
}

function signalDetails(row) {
	const pairs = signalPairs(row);
	if (!pairs.some((pair) => hasDetailValue(pair.value))) {
		return [];
	}
	return [detailSubheading("Signals"), ...pairs];
}

function signalPairs(row) {
	return [
		detailPair("Flags", multilineDetail(row.flags)),
		...providerSignalPairs(row),
	];
}

function providerSignalPairs(row) {
	const entry = row.entry;
	return [
		detailPair("Cloud provider", entry.cloud?.provider),
		detailPair("Cloud service", entry.cloud?.service),
		detailPair("Cloud region", entry.cloud?.region),
		detailPair("VPN provider", entry.vpnProvider),
		detailPair("Public proxy", publicProxyDetail(entry.publicProxyLastSeen)),
		detailPair("Scanner", entry.scanner),
		detailPair("Crawler", entry.crawler),
		detailPair("High risk", multilineDetail(entry.highRisk)),
	];
}

function publicProxyDetail(lastSeen) {
	return lastSeen ? `Last seen ${lastSeen}` : "";
}

function multilineDetail(lines = []) {
	if (lines.length === 0) {
		return "";
	}

	const fragment = document.createDocumentFragment();
	for (const [index, line] of lines.entries()) {
		if (index > 0) {
			fragment.appendChild(document.createElement("br"));
		}
		fragment.appendChild(document.createTextNode(line));
	}
	return fragment;
}

function occurrenceDetail(count) {
	return `${count.toLocaleString()} ${plural(count, "time")}`;
}

function detailPair(label, value) {
	return { label, value };
}

function detailSubheading(label) {
	return { subheading: label };
}

function detailGroup(label, pairs) {
	return { label, pairs: pairs.filter((pair) => pair.subheading || hasDetailValue(pair.value)) };
}

function hasDetailValue(value) {
	return value instanceof Node || Boolean(value);
}

function networkRange(network) {
	return network ? `${network.firstIp} - ${network.lastIp}` : "";
}

function hasLocationDetail(row) {
	return Boolean(
		row.country || row.region || row.city || row.entry.geo?.timezone || coordinates(row.entry.geo),
	);
}

function valueOrDash(value) {
	return value || "—";
}

function coordinates(geo) {
	if (!geo?.hasLocation) {
		return "";
	}
	return `${geo.latitude}, ${geo.longitude}`;
}

function filterRows(rows) {
	return rows.filter((row) => rowMatchesFiltersExcept(row, ""));
}

function rowMatchesFiltersExcept(row, excludedKey) {
	for (const [key, selectedValues] of state.filters) {
		if (key === excludedKey) {
			continue;
		}
		if (!selectedValues.has(rowValue(row, key))) {
			return false;
		}
	}

	const shouldCheckFlags = excludedKey !== FLAG_FILTER_KEY && state.flagFilters.size > 0;
	if (shouldCheckFlags && !rowMatchesFlagFilters(row)) {
		return false;
	}

	return true;
}

function rowMatchesFlagFilters(row) {
	for (const flag of state.flagFilters) {
		if (flag === "" && row.flags.length === 0) {
			return true;
		}
		if (flag !== "" && row.flagSet.has(flag)) {
			return true;
		}
	}
	return false;
}

function sortRows(rows, sort) {
	const sorted = rows.slice();
	if (!sort) {
		return sorted;
	}

	sorted.sort((a, b) => {
		const compared = compareRows(a, b, sort.key, sort.direction);
		if (compared !== 0) {
			return compared;
		}
		return a.index - b.index;
	});
	return sorted;
}

function compareRows(a, b, key, direction) {
	if (key === "ip") {
		return compareIP(a.ipSortKey, b.ipSortKey, direction);
	}
	if (key === "occurrences") {
		return compareNumericValues(a.occurrences, b.occurrences, direction);
	}
	if (key === "flags") {
		return compareNullableValues(a.flags.join(" | "), b.flags.join(" | "), direction);
	}
	if (key === "asn") {
		return compareASN(a, b, direction);
	}
	return compareNullableValues(rowValue(a, key), rowValue(b, key), direction);
}

function compareNumericValues(a, b, direction) {
	const compared = compareNumbers(a, b);
	return direction === SORT_DIRECTION.asc ? compared : -compared;
}

function compareIP(a, b, direction) {
	const familyCompared = compareNumbers(a.family, b.family);
	const compared = familyCompared === 0
		? compareBigInts(a.value, b.value)
		: familyCompared;
	return direction === SORT_DIRECTION.asc ? compared : -compared;
}

function compareNumbers(a, b) {
	return a - b;
}

function compareBigInts(a, b) {
	if (a < b) {
		return -1;
	}
	if (a > b) {
		return 1;
	}
	return 0;
}

function compareASN(a, b, direction) {
	const emptyCompared = compareEmpty(a.asn, b.asn);
	if (emptyCompared !== 0) {
		return emptyCompared;
	}
	if (a.asnNumber !== b.asnNumber) {
		return direction === SORT_DIRECTION.asc
			? a.asnNumber - b.asnNumber
			: b.asnNumber - a.asnNumber;
	}
	return compareNullableValues(a.asn, b.asn, direction);
}

function compareNullableValues(a, b, direction) {
	const emptyCompared = compareEmpty(a, b);
	if (emptyCompared !== 0) {
		return emptyCompared;
	}
	const compared = collator.compare(a, b);
	return direction === SORT_DIRECTION.asc ? compared : -compared;
}

function compareEmpty(a, b) {
	const aEmpty = a === "";
	const bEmpty = b === "";
	if (aEmpty && !bEmpty) {
		return 1;
	}
	if (!aEmpty && bEmpty) {
		return -1;
	}
	return 0;
}

function rowValue(row, key) {
	return row[key] || "";
}

function toggleFilterValue(key, value, checked) {
	const values = new Set(state.filters.get(key) || []);
	if (checked) {
		values.add(value);
	} else {
		values.delete(value);
	}

	if (values.size === 0) {
		state.filters.delete(key);
	} else {
		state.filters.set(key, values);
	}
	renderApp();
}

function toggleFlagFilter(flag, checked) {
	if (checked) {
		state.flagFilters.add(flag);
	} else {
		state.flagFilters.delete(flag);
	}
	renderApp();
}

function toggleSanctionsFilter(checked) {
	for (const flag of SANCTIONS_FLAGS) {
		if (checked) {
			state.flagFilters.add(flag);
		} else {
			state.flagFilters.delete(flag);
		}
	}
	renderApp();
}

function clearFilters() {
	state.filters = new Map();
	state.flagFilters = new Set();
	state.openFilterKey = null;
	renderApp();
}

function clearFilter(key) {
	if (key === FLAG_FILTER_KEY) {
		state.flagFilters = new Set();
	} else {
		state.filters.delete(key);
	}
	state.openFilterKey = null;
	renderApp();
}

function clearFilterValue(key, value) {
	const values = new Set(state.filters.get(key) || []);
	values.delete(value);
	if (values.size === 0) {
		state.filters.delete(key);
	} else {
		state.filters.set(key, values);
	}
	state.openFilterKey = null;
	renderApp();
}

function clearFlagValue(flag) {
	state.flagFilters.delete(flag);
	state.openFilterKey = null;
	renderApp();
}

function toggleFilterMenu(key) {
	setOpenFilterMenu(state.openFilterKey === key ? null : key);
}

function setOpenFilterMenu(key) {
	state.openFilterKey = key;
	for (const shell of controlsNode.querySelectorAll("[data-menu-shell]")) {
		const isOpen = shell.dataset.menuShell === key;
		shell.querySelector(".filter-menu").hidden = !isOpen;
		shell.querySelector("[data-filter-menu]").setAttribute("aria-expanded", String(isOpen));
	}
}

function toggleTableMode() {
	state.tableMode = nextTableMode();
	writeTableModeCookie(state.tableMode);
	if (state.tableMode === TABLE_MODE.copy) {
		state.expandedRows = new Set();
	}
	clearCellCopyMessage();
	renderApp();
}

function nextTableMode() {
	return state.tableMode === TABLE_MODE.copy ? TABLE_MODE.details : TABLE_MODE.copy;
}

function tableModeLabel(mode) {
	return mode === TABLE_MODE.details ? "Row details" : "Copy cells";
}

async function copyCellValue(cell) {
	try {
		await copyText(cell.dataset.copyValue);
		showCellCopyMessage(cell);
	} catch (err) {
		showError(err.message);
	}
}

function showCellCopyMessage(cell) {
	clearCellCopyMessage();

	const rect = cell.getBoundingClientRect();
	const message = document.createElement("span");
	message.className = "cell-copy-message";
	message.setAttribute("role", "status");
	message.textContent = "Copied";
	message.style.left = `${rect.left + 12}px`;
	message.style.top = `${rect.top}px`;
	document.body.appendChild(message);

	state.copyMessageReset = window.setTimeout(() => {
		message.remove();
		state.copyMessageReset = null;
	}, 1200);
}

function clearCellCopyMessage() {
	document.querySelector(".cell-copy-message")?.remove();
	clearCopyMessageReset();
}

function clearCopyMessageReset() {
	if (state.copyMessageReset) {
		window.clearTimeout(state.copyMessageReset);
		state.copyMessageReset = null;
	}
}

function activeFilterCount() {
	let count = state.flagFilters.size;
	for (const values of state.filters.values()) {
		count += values.size;
	}
	return count;
}

function filterOptions(rows, key) {
	const counts = new Map();
	for (const row of rows) {
		if (!rowMatchesFiltersExcept(row, key)) {
			continue;
		}
		const option = rowValue(row, key);
		counts.set(option, (counts.get(option) || 0) + 1);
	}
	addSelectedFilterOptions(counts, key);
	return countedOptions(counts);
}

function flagOptions(rows) {
	const counts = new Map();
	for (const row of rows) {
		if (!rowMatchesFiltersExcept(row, FLAG_FILTER_KEY)) {
			continue;
		}
		if (row.flags.length === 0) {
			counts.set("", (counts.get("") || 0) + 1);
			continue;
		}
		for (const flag of row.flags) {
			counts.set(flag, (counts.get(flag) || 0) + 1);
		}
	}
	addSelectedFlagOptions(counts);
	return countedOptions(counts);
}

function addSelectedFilterOptions(counts, key) {
	const selectedValues = state.filters.get(key);
	if (!selectedValues) {
		return;
	}
	for (const value of selectedValues) {
		if (!counts.has(value)) {
			counts.set(value, 0);
		}
	}
}

function addSelectedFlagOptions(counts) {
	for (const flag of state.flagFilters) {
		if (!counts.has(flag)) {
			counts.set(flag, 0);
		}
	}
}

function countedOptions(counts) {
	return Array.from(counts, ([itemValue, count]) => ({ value: itemValue, count }))
		.sort((a, b) => compareFilterOptions(a.value, b.value));
}

function compareFilterOptions(a, b) {
	const emptyCompared = compareEmptyFirst(a, b);
	if (emptyCompared !== 0) {
		return emptyCompared;
	}
	return collator.compare(a, b);
}

function compareEmptyFirst(a, b) {
	const aEmpty = a === "";
	const bEmpty = b === "";
	if (aEmpty && !bEmpty) {
		return -1;
	}
	if (!aEmpty && bEmpty) {
		return 1;
	}
	return 0;
}

function filterOptionLabel(value, groupLabel) {
	if (value !== "") {
		return value;
	}
	return `No ${groupLabel}`;
}

function cycleSort(key) {
	if (!state.sort || state.sort.key !== key) {
		state.sort = { key, direction: defaultSortDirection(key) };
	} else if (state.sort.direction === defaultSortDirection(key)) {
		state.sort = { key, direction: alternateSortDirection(key) };
	} else {
		state.sort = null;
	}
	renderApp();
}

function defaultSortDirection(key) {
	return key === "occurrences" ? SORT_DIRECTION.desc : SORT_DIRECTION.asc;
}

function alternateSortDirection(key) {
	return defaultSortDirection(key) === SORT_DIRECTION.asc
		? SORT_DIRECTION.desc
		: SORT_DIRECTION.asc;
}

function sortIndicator(key) {
	if (!state.sort || state.sort.key !== key) {
		return "";
	}
	return state.sort.direction === SORT_DIRECTION.asc ? " ↑" : " ↓";
}

function toggleExpandedRow(index) {
	const summaryRow = resultsNode.querySelector(`[data-expand-row="${index}"]`);
	if (state.expandedRows.has(index)) {
		state.expandedRows.delete(index);
		setSummaryRowExpanded(summaryRow, false);
		detailRowByIndex(index).remove();
	} else {
		state.expandedRows.add(index);
		setSummaryRowExpanded(summaryRow, true);
		summaryRow.after(renderDetailRow(resultRowByIndex(index)));
		revealDetailRow(index);
	}
}

function setSummaryRowExpanded(row, expanded) {
	row.dataset.expanded = String(expanded);
	row.setAttribute("aria-expanded", String(expanded));
}

function detailRowByIndex(index) {
	return resultsNode.querySelector(`[data-detail-row="${index}"]`);
}

function resultRowByIndex(index) {
	return state.rows.find((row) => row.index === index);
}

function showError(message) {
	statusNode.className = "lookup-status";
	statusNode.dataset.status = "error";
	statusNode.textContent = message;
}

function hideStatus() {
	statusNode.className = "lookup-status";
	statusNode.dataset.status = "idle";
	statusNode.textContent = "";
}

function setBusy(isBusy) {
	state.isBusy = isBusy;
	submitButton.textContent = isBusy ? "Looking up..." : "Lookup";
	form.setAttribute("aria-busy", String(isBusy));
	updateFormState();
}

function setSharing(isSharing) {
	state.isSharing = isSharing;
	clearShareButtonReset();
	updateFormState();
}

function showShareCopied() {
	state.shareButtonReset = window.setTimeout(() => {
		state.shareButtonReset = null;
		if (!state.isSharing) {
			updateShareButton();
		}
	}, 1800);
	updateShareButton();
}

function clearShareButtonReset() {
	if (state.shareButtonReset) {
		window.clearTimeout(state.shareButtonReset);
		state.shareButtonReset = null;
	}
}

function updateFormState() {
	updateInputSize();
	submitButton.disabled = !canSubmitLookup();
	updateShareButton();
}

function updateShareButton(button = shareButtonNode()) {
	if (!button) {
		return;
	}
	const canShare = canShareLookup();
	button.disabled = !canShare;
	button.textContent = shareButtonText(canShare);
}

function shareButtonNode() {
	return resultsNode.querySelector("[data-share-button]");
}

function shareButtonText(canShare) {
	if (state.isSharing) {
		return "Sharing...";
	}
	if (state.shareButtonReset && canShare) {
		return "Copied";
	}
	return "Share lookup";
}

function canSubmitLookup() {
	if (state.isBusy || inputNode.value.trim() === "") {
		return false;
	}
	return !matchesLastLookup(inputNode.value, encodedLookupBody(inputNode.value));
}

function canShareLookup() {
	if (state.isBusy || state.isSharing || !state.lastLookupReport?.stats.reported) {
		return false;
	}
	return matchesLastLookup(inputNode.value, encodedLookupBody(inputNode.value));
}

function sharedBearerFromHash() {
	if (!window.location.hash.startsWith("#")) {
		return "";
	}
	return new URLSearchParams(window.location.hash.slice(1)).get("s") || "";
}

function sharePathForBearer(bearer) {
	return `/#s=${encodeURIComponent(bearer)}`;
}

function shouldClearSharedHash(input) {
	return state.sharedLookupInput !== null && input !== state.sharedLookupInput;
}

function clearSharedHash() {
	window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
	state.sharedLookupInput = null;
}

async function copySharePath(path) {
	const url = new URL(path, window.location.origin).href;
	await copyText(url);
}

async function copyText(text) {
	if (navigator.clipboard?.writeText) {
		await navigator.clipboard.writeText(text);
		return;
	}
	copyTextWithTextArea(text);
}

function copyTextWithTextArea(text) {
	const node = document.createElement("textarea");
	node.value = text;
	node.setAttribute("readonly", "");
	node.style.position = "fixed";
	node.style.opacity = "0";
	document.body.appendChild(node);
	node.select();
	const copied = document.execCommand("copy");
	node.remove();
	if (!copied) {
		throw new Error("Share link created, but copying failed.");
	}
}

function updateInputSize() {
	const used = formatBytes(byteLength(encodedLookupBody(inputNode.value)));
	const limit = formatBytes(maxLookupBodyBytes());
	inputSizeNode.textContent = `${used} / ${limit}`;
}

function scrollToLookupOutput() {
	const target = controlsNode.hidden ? resultsNode : controlsNode;
	target.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
}

function updateScrollToLookupButton() {
	scrollToLookupButton.hidden = !shouldShowScrollToLookupButton();
}

function shouldShowScrollToLookupButton() {
	const tableHead = resultsNode.querySelector(".results-head");
	return state.report?.stats.reported > 0
		&& tableHead
		&& tableHead.getBoundingClientRect().bottom < 0;
}

function revealDetailRow(index) {
	const row = resultsNode.querySelector(`[data-detail-row="${index}"]`);
	row.scrollIntoView({ behavior: scrollBehavior(), block: "nearest", inline: "nearest" });
}

function scrollBehavior() {
	return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
}

function emptyState(title, message, tone = "") {
	const wrapper = document.createElement("div");
	wrapper.className = tone === "quiet" ? "empty-state empty-state-quiet" : "empty-state";

	const heading = document.createElement("h2");
	heading.className = "empty-state-title";
	heading.textContent = title;

	wrapper.appendChild(heading);

	if (message) {
		const p = document.createElement("p");
		p.className = "empty-state-message";
		p.textContent = message;
		wrapper.appendChild(p);
	}
	return wrapper;
}

function formatBytes(bytes) {
	if (bytes < 1024) {
		return `${bytes} B`;
	}
	return `${Math.ceil(bytes / 1024)} KiB`;
}
