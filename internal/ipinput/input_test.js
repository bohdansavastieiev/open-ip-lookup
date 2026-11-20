import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { extractIPs } from "../server/static/ipinput.js";

// Same cases as input_test.go: the browser must send exactly the IPs the server would find.
const cases = JSON.parse(readFileSync(new URL("testdata/cases.json", import.meta.url), "utf8"));

for (const { name, input, ips } of cases) {
	test(name, () => {
		assert.deepEqual(extractIPs(input), ips);
	});
}
