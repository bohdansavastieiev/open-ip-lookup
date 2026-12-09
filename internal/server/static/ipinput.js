// Mirrors internal/ipinput.Parse, which uses Go's netip.ParseAddr, so that only IP addresses leave the
// browser. Both are tested on internal/ipinput/testdata/cases.json.
const DEFANGED = /[[({](\.|dot|:)[\])}]/gi;
const RUN = /[0-9A-Fa-f.:]+/g;
const ENDS_WITH_LETTER = /\p{L}$/u;
const HEX_GROUP = /^[0-9A-Fa-f]*/;
const IPV4_OCTET = /^(0|[1-9][0-9]{0,2})$/;

export function extractIPs(text) {
	return findIPs(text).map((found) => found.ip);
}

// findIPs also returns where each IP sits in the original text, so the page can highlight it.
export function findIPs(text) {
	const { clean, toOriginal } = refang(text);
	const found = [];
	for (const { 0: run, index } of clean.matchAll(RUN)) {
		// Most runs are bits of words, such as "e" or "ad"; an IP needs a dot or a colon.
		if (!run.includes(".") && !run.includes(":")) {
			continue;
		}
		const gluedToWord = ENDS_WITH_LETTER.test(clean.slice(Math.max(0, index - 2), index));
		for (const [start, end] of runSpans(run, gluedToWord)) {
			const ip = clean.slice(index + start, index + end);
			found.push({ ip, start: toOriginal(index + start), end: toOriginal(index + end) });
		}
	}
	return found;
}

// refang replaces defanged separators and maps positions in the clean text back to the original.
function refang(text) {
	const shifts = [];
	let delta = 0;
	const clean = text.replace(DEFANGED, (match, separator, offset) => {
		shifts.push([offset - delta + 1, delta + match.length - 1]);
		delta += match.length - 1;
		return separator === ":" ? ":" : ".";
	});
	const toOriginal = (position) => {
		let low = 0;
		let high = shifts.length;
		while (low < high) {
			const middle = (low + high) >> 1;
			if (shifts[middle][0] <= position) {
				low = middle + 1;
			} else {
				high = middle;
			}
		}
		return position + (low === 0 ? 0 : shifts[low - 1][1]);
	};
	return { clean, toOriginal };
}

// See appendRunIPs in internal/ipinput/input.go. Spans are [start, end) offsets in the run.
function runSpans(run, gluedToWord) {
	let offset = 0;
	const colon = run.indexOf(":");
	if (gluedToWord && colon !== -1) {
		offset = colon + 1;
		run = run.slice(offset);
	}
	offset += run.length - run.replace(/^\.+/, "").length;
	run = run.replace(/^\.+|\.+$/g, "");

	if (isIP(run)) {
		return [[offset, offset + run.length]];
	}
	if (run.endsWith(":") && !run.endsWith("::") && isIP(run.slice(0, -1))) {
		return [[offset, offset + run.length - 1]];
	}
	const spans = [];
	for (const part of run.split(":")) {
		if (isIP(part)) {
			spans.push([offset, offset + part.length]);
		}
		offset += part.length + 1;
	}
	return spans;
}

function isIP(s) {
	const separator = s.search(/[.:]/);
	if (separator === -1) {
		return false;
	}
	return s[separator] === "." ? isIPv4(s) : isIPv6(s);
}

function isIPv4(s) {
	const octets = s.split(".");
	return octets.length === 4 && octets.every((octet) => IPV4_OCTET.test(octet) && Number(octet) <= 255);
}

function isIPv6(s) {
	let rest = s;
	let groups = 0;
	let ellipsis = rest.startsWith("::");
	if (ellipsis) {
		rest = rest.slice(2);
		if (rest === "") {
			return true;
		}
	}

	while (groups < 8) {
		const digits = HEX_GROUP.exec(rest)[0].length;
		if (digits === 0 || digits > 4) {
			return false;
		}

		if (rest[digits] === ".") {
			if ((!ellipsis && groups !== 6) || groups > 6 || !isIPv4(rest)) {
				return false;
			}
			rest = "";
			groups += 2;
			break;
		}

		groups++;
		rest = rest.slice(digits);
		if (rest === "") {
			break;
		}
		if (rest[0] !== ":" || rest.length === 1) {
			return false;
		}
		rest = rest.slice(1);

		if (rest[0] === ":") {
			if (ellipsis) {
				return false;
			}
			ellipsis = true;
			rest = rest.slice(1);
			if (rest === "") {
				break;
			}
		}
	}

	return rest === "" && (groups < 8 ? ellipsis : !ellipsis);
}
