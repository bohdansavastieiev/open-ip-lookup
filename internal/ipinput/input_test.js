import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { extractIPs, findIPs } from "../server/static/ipinput.js";

// Same cases as input_test.go: the browser must send exactly the IPs the server would find.
const cases = JSON.parse(readFileSync(new URL("testdata/cases.json", import.meta.url), "utf8"));

for (const { name, input, ips } of cases) {
	test(name, () => {
		const found = findIPs(input);
		assert.deepEqual(extractIPs(input), ips);
		assert.deepEqual(found.map((item) => item.ip), ips);
		let prevEnd = 0;
		for (const { ip, start, end } of found) {
			assert.ok(start >= prevEnd && start < end && end <= input.length);
			assert.deepEqual(extractIPs(input.slice(start, end)), [ip]);
			prevEnd = end;
		}
	});
}

const exactSpanCases = [
	["plain IPv4 with spaces", "  1.2.3.4  ", [["1.2.3.4", 2, 9]]],
	["defanged IPv4", "hit 1[.]2(dot)3{.}4 now", [["1.2.3.4", 4, 19]]],
	["IPv4 with port and label", "src=10.0.0.1:443 end", [["10.0.0.1", 4, 12]]],
	["glued label IPv4", "addr:8.8.8.8, next", [["8.8.8.8", 5, 12]]],
	["bracketed IPv6 URL", "https://[2001:db8::1]:8443/x", [["2001:db8::1", 9, 20]]],
	["mixed lines", "1.1.1.1\n::1 ", [["1.1.1.1", 0, 7], ["::1", 8, 11]]],
];

for (const [name, input, expected] of exactSpanCases) {
	test(`exact spans: ${name}`, () => {
		const actual = findIPs(input).map(({ ip, start, end }) => [ip, start, end]);
		assert.deepEqual(actual, expected);
	});
}
