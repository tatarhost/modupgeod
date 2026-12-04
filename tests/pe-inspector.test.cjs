"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const inspector = require("../pe-inspector.js");

function makePe(options) {
  const opts = options || {};
  const bytes = Buffer.alloc(0x800);

  bytes.writeUInt16LE(0x5a4d, 0x00);
  bytes.writeUInt32LE(0x80, 0x3c);
  bytes.writeUInt32LE(0x00004550, 0x80);

  const coff = 0x84;
  bytes.writeUInt16LE(0x8664, coff);
  bytes.writeUInt16LE(1, coff + 2);
  bytes.writeUInt16LE(240, coff + 16);

  const optional = coff + 20;
  bytes.writeUInt16LE(0x20b, optional);
  bytes.writeUInt32LE(0x200, optional + 60);
  bytes.writeUInt32LE(16, optional + 108);
  const directories = optional + 112;
  bytes.writeUInt32LE(opts.exports && opts.exports.length ? 0x1000 : 0, directories);
  bytes.writeUInt32LE(opts.exports && opts.exports.length ? 0x80 : 0, directories + 4);
  bytes.writeUInt32LE(opts.imports && opts.imports.length ? 0x1100 : 0, directories + 8);
  bytes.writeUInt32LE(opts.imports && opts.imports.length ? 40 : 0, directories + 12);

  const section = optional + 240;
  bytes.write(".rdata", section, "ascii");
  bytes.writeUInt32LE(0x600, section + 8);
  bytes.writeUInt32LE(0x1000, section + 12);
  bytes.writeUInt32LE(0x600, section + 16);
  bytes.writeUInt32LE(0x200, section + 20);

  if (opts.exports && opts.exports.length) {
    const exp = 0x200;
    bytes.writeUInt32LE(1, exp + 16);
    bytes.writeUInt32LE(opts.exports.length, exp + 20);
    bytes.writeUInt32LE(opts.exports.length, exp + 24);
    bytes.writeUInt32LE(0x1040, exp + 28);
    bytes.writeUInt32LE(0x1048, exp + 32);
    bytes.writeUInt32LE(0x1050, exp + 36);
    opts.exports.forEach((name, index) => {
      bytes.writeUInt32LE(0x1550 + index * 0x10, 0x240 + index * 4);
      bytes.writeUInt32LE(0x1540 + index * 0x20, 0x248 + index * 4);
      bytes.writeUInt16LE(index, 0x250 + index * 2);
      bytes.write(name + "\0", 0x740 + index * 0x20, "ascii");
    });
  }

  if (opts.imports && opts.imports.length) {
    const descriptor = 0x300;
    bytes.writeUInt32LE(0x1180, descriptor);
    bytes.writeUInt32LE(0x1160, descriptor + 12);
    bytes.writeUInt32LE(0x11a0, descriptor + 16);
    bytes.write((opts.importModule || "dep.dll") + "\0", 0x360, "ascii");
    opts.imports.forEach((name, index) => {
      bytes.writeBigUInt64LE(BigInt(0x11c0 + index * 0x20), 0x380 + index * 8);
      bytes.writeUInt16LE(0, 0x3c0 + index * 0x20);
      bytes.write(name + "\0", 0x3c2 + index * 0x20, "ascii");
    });
  }

  return new Uint8Array(bytes);
}

test("parsePE reads import and export names", () => {
  const result = inspector.parsePE(makePe({
    exports:["Provided"],
    imports:["Required"]
  }));
  assert.equal(result.architecture, "x64");
  assert.deepEqual(result.exports, ["Provided"]);
  assert.equal(result.imports[0].module, "dep.dll");
  assert.deepEqual(result.imports[0].symbols, [{name:"Required"}]);
});

test("inspect reports a missing exported function", () => {
  const importer = makePe({imports:["MissingFunction"]});
  const dependency = makePe({exports:["DifferentFunction"]});
  const result = inspector.inspect([
    {path:"mod.dll",data:importer},
    {path:"dep.dll",data:dependency}
  ]);
  assert.equal(result.missingSymbols.length, 1);
  assert.equal(result.missingSymbols[0].symbol, "MissingFunction");
  assert.equal(result.missingSymbols[0].module, "dep.dll");
});

test("inspect passes when the dependency exports the requested function", () => {
  const importer = makePe({imports:["ExpectedFunction"]});
  const dependency = makePe({exports:["ExpectedFunction"]});
  const result = inspector.inspect([
    {path:"mod.dll",data:importer},
    {path:"dep.dll",data:dependency}
  ]);
  assert.equal(result.missingSymbols.length, 0);
});

test("inspect marks imports from unbundled libraries as external", () => {
  const importer = makePe({imports:["ExternalFunction"],importModule:"Geode.dll"});
  const result = inspector.inspect([{path:"mod.dll",data:importer}]);
  assert.equal(result.externalImports.length, 1);
  assert.equal(result.externalImports[0].module, "Geode.dll");
});

test("unsupported DLL formats appear as parse errors instead of false success", () => {
  const result = inspector.inspect([{path:"not-pe.dll",data:new Uint8Array([1,2,3,4])}]);
  assert.equal(result.parsed.length, 0);
  assert.equal(result.parseErrors.length, 1);
});
