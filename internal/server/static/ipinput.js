// Mirrors internal/ipinput.Parse, which uses Go's netip.ParseAddr, so that only IP addresses leave the
// browser. Both are tested on internal/ipinput/testdata/cases.json.
const DEFANGED = /[[({](\.|dot|:)[\])}]/gi;
const RUN = /[0-9A-Fa-f.:]+/g;
const ENDS_WITH_LETTER = /\p{L}$/u;
const HEX_GROUP = /^[0-9A-Fa-f]*/;
const IPV4_OCTET = /^(0|[1-9][0-9]{0,2})$/;

export function extractIPs(text) {
	text = text.replace(DEFANGED, (_, separator) => (separator === ":" ? ":" : "."));
	const ips = [];
	for (const { 0: run, index } of text.matchAll(RUN)) {
		// Most runs are bits of words, such as "e" or "ad"; an IP needs a dot or a colon.
		if (!run.includes(".") && !run.includes(":")) {
			continue;
		}
		const gluedToWord = ENDS_WITH_LETTER.test(text.slice(Math.max(0, index - 2), index));
		ips.push(...runIPs(run, gluedToWord));
	}
	return ips;
}

// See appendRunIPs in internal/ipinput/input.go.
function runIPs(run, gluedToWord) {
	const colon = run.indexOf(":");
	if (gluedToWord && colon !== -1) {
		run = run.slice(colon + 1);
	}
	run = run.replace(/^\.+|\.+$/g, "");

	if (isIP(run)) {
		return [run];
	}
	if (run.endsWith(":") && !run.endsWith("::") && isIP(run.slice(0, -1))) {
		return [run.slice(0, -1)];
	}
	return run.split(":").filter(isIP);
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
