// Offline fixture runner. Only execute the project's own template in tests.
"use strict";
const fs = require("node:fs");
const vm = require("node:vm");
const fixture = JSON.parse(fs.readFileSync(0, "utf8"));
const result = vm.runInNewContext(fixture.script + "\nmain(input)", {input:fixture.config}, {timeout:1000});
process.stdout.write(JSON.stringify(result));
