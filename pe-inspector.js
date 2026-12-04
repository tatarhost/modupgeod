(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (root) root.ModUpGeodePE = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function asView(source) {
    if (source instanceof Uint8Array) {
      return new DataView(source.buffer, source.byteOffset, source.byteLength);
    }
    if (source instanceof ArrayBuffer) return new DataView(source);
    if (ArrayBuffer.isView(source)) {
      return new DataView(source.buffer, source.byteOffset, source.byteLength);
    }
    throw new TypeError("Expected an ArrayBuffer or typed array");
  }

  function parsePE(source) {
    var view = asView(source);
    var length = view.byteLength;

    function requireRange(offset, size, label) {
      if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(size) ||
          offset < 0 || size < 0 || offset + size > length) {
        throw new Error("Invalid PE range: " + label);
      }
    }
    function u16(offset, label) {
      requireRange(offset, 2, label);
      return view.getUint16(offset, true);
    }
    function u32(offset, label) {
      requireRange(offset, 4, label);
      return view.getUint32(offset, true);
    }
    function readAscii(offset, max, label) {
      requireRange(offset, 1, label);
      var chars = [];
      for (var i = 0; i < max && offset + i < length; i++) {
        var value = view.getUint8(offset + i);
        if (value === 0) return chars.join("");
        chars.push(String.fromCharCode(value));
      }
      throw new Error("Unterminated PE string: " + label);
    }

    if (length < 0x40 || u16(0, "DOS signature") !== 0x5a4d) {
      throw new Error("Not a Windows PE file");
    }
    var peOffset = u32(0x3c, "PE header offset");
    requireRange(peOffset, 24, "PE/COFF header");
    if (u32(peOffset, "PE signature") !== 0x00004550) {
      throw new Error("Invalid PE signature");
    }

    var coff = peOffset + 4;
    var machine = u16(coff, "machine");
    var sectionCount = u16(coff + 2, "section count");
    var optionalSize = u16(coff + 16, "optional header size");
    if (sectionCount > 96) throw new Error("Unreasonable PE section count");
    var optional = coff + 20;
    requireRange(optional, optionalSize, "optional header");
    var magic = u16(optional, "optional header magic");
    var is64 = magic === 0x20b;
    if (!is64 && magic !== 0x10b) throw new Error("Unsupported PE optional header");

    var numberOfDirectoriesOffset = optional + (is64 ? 108 : 92);
    var directoryBase = optional + (is64 ? 112 : 96);
    var numberOfDirectories = u32(numberOfDirectoriesOffset, "data directory count");
    if (numberOfDirectories > 16) numberOfDirectories = 16;

    var sizeOfHeaders = u32(optional + 60, "size of headers");
    var sectionTable = optional + optionalSize;
    requireRange(sectionTable, sectionCount * 40, "section table");

    var sections = [];
    for (var sectionIndex = 0; sectionIndex < sectionCount; sectionIndex++) {
      var section = sectionTable + sectionIndex * 40;
      sections.push({
        virtualSize: u32(section + 8, "section virtual size"),
        virtualAddress: u32(section + 12, "section virtual address"),
        rawSize: u32(section + 16, "section raw size"),
        rawPointer: u32(section + 20, "section raw pointer")
      });
    }

    function rvaToOffset(rva, label) {
      if (!rva) return 0;
      if (rva < sizeOfHeaders) {
        requireRange(rva, 1, label);
        return rva;
      }
      for (var i = 0; i < sections.length; i++) {
        var item = sections[i];
        var span = Math.max(item.virtualSize, item.rawSize);
        if (rva >= item.virtualAddress && rva - item.virtualAddress < span) {
          var delta = rva - item.virtualAddress;
          if (delta >= item.rawSize) throw new Error("RVA points outside raw section data: " + label);
          var offset = item.rawPointer + delta;
          requireRange(offset, 1, label);
          return offset;
        }
      }
      throw new Error("Unmapped PE RVA: " + label);
    }

    function directory(index) {
      if (index >= numberOfDirectories) return {rva:0, size:0};
      var address = directoryBase + index * 8;
      if (address + 8 > optional + optionalSize) return {rva:0, size:0};
      return {
        rva: u32(address, "directory RVA"),
        size: u32(address + 4, "directory size")
      };
    }

    function readCStringRva(rva, label) {
      return readAscii(rvaToOffset(rva, label), 4096, label);
    }

    var exportedNames = [];
    var exportedOrdinals = [];
    var exportDir = directory(0);
    if (exportDir.rva && exportDir.size >= 40) {
      var exp = rvaToOffset(exportDir.rva, "export directory");
      var ordinalBase = u32(exp + 16, "export ordinal base");
      var functionCount = u32(exp + 20, "export function count");
      var nameCount = u32(exp + 24, "export name count");
      var functionsRva = u32(exp + 28, "export address table");
      var namesRva = u32(exp + 32, "export name table");
      var ordinalsRva = u32(exp + 36, "export ordinal table");
      if (functionCount > 200000 || nameCount > 200000) {
        throw new Error("Unreasonable export table size");
      }

      if (functionsRva && functionCount) {
        var functions = rvaToOffset(functionsRva, "export address table");
        for (var f = 0; f < functionCount; f++) {
          requireRange(functions + f * 4, 4, "export address");
          if (u32(functions + f * 4, "export address")) {
            exportedOrdinals.push(ordinalBase + f);
          }
        }
      }
      if (nameCount && namesRva && ordinalsRva) {
        var names = rvaToOffset(namesRva, "export name table");
        var ordinals = rvaToOffset(ordinalsRva, "export ordinal table");
        for (var n = 0; n < nameCount; n++) {
          var nameRva = u32(names + n * 4, "export name RVA");
          var ordinalIndex = u16(ordinals + n * 2, "export name ordinal");
          if (ordinalIndex >= functionCount) continue;
          exportedNames.push(readCStringRva(nameRva, "export name"));
        }
      }
    }

    var imports = [];
    var importDir = directory(1);
    if (importDir.rva && importDir.size >= 20) {
      var importOffset = rvaToOffset(importDir.rva, "import directory");
      var descriptorLimit = Math.min(Math.floor(importDir.size / 20) + 1, 4096);
      var ordinalMask = is64 ? 0x8000000000000000n : 0x80000000n;
      for (var d = 0; d < descriptorLimit; d++) {
        var descriptor = importOffset + d * 20;
        requireRange(descriptor, 20, "import descriptor");
        var originalThunk = u32(descriptor, "original thunk");
        var nameRva = u32(descriptor + 12, "import name RVA");
        var firstThunk = u32(descriptor + 16, "first thunk");
        if (!originalThunk && !nameRva && !firstThunk) break;
        if (!nameRva) continue;

        var moduleName = readCStringRva(nameRva, "import module name");
        var thunkRva = originalThunk || firstThunk;
        var thunkOffset = rvaToOffset(thunkRva, "import lookup table");
        var symbols = [];
        for (var t = 0; t < 100000; t++) {
          var entryOffset = thunkOffset + t * (is64 ? 8 : 4);
          requireRange(entryOffset, is64 ? 8 : 4, "import thunk");
          var thunkValue = is64 ? view.getBigUint64(entryOffset, true) : BigInt(u32(entryOffset, "import thunk"));
          if (thunkValue === 0n) break;
          if ((thunkValue & ordinalMask) !== 0n) {
            symbols.push({ordinal: Number(thunkValue & 0xffffn)});
          } else {
            var symbolRva = Number(thunkValue & 0x7fffffffn);
            var symbolOffset = rvaToOffset(symbolRva, "import symbol");
            requireRange(symbolOffset, 2, "import hint");
            symbols.push({name: readAscii(symbolOffset + 2, 4096, "import symbol name")});
          }
        }
        imports.push({module:moduleName, symbols:symbols});
      }
    }

    return {
      isPE: true,
      machine: machine,
      architecture: machine === 0x8664 ? "x64" :
        machine === 0x14c ? "x86" :
        machine === 0xaa64 ? "arm64" : "unknown",
      bitness: is64 ? 64 : 32,
      exports: exportedNames,
      exportOrdinals: exportedOrdinals,
      imports: imports
    };
  }

  function basename(path) {
    return String(path || "").replace(/\\/g, "/").split("/").pop().toLowerCase();
  }

  function isWindowsSystemModule(name) {
    var value = basename(name);
    var known = [
      "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
      "gdi32full.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
      "oleaut32.dll", "comdlg32.dll", "combase.dll", "ws2_32.dll",
      "winmm.dll", "shlwapi.dll", "ntdll.dll", "bcrypt.dll",
      "bcryptprimitives.dll", "crypt32.dll", "secur32.dll",
      "version.dll", "imm32.dll", "setupapi.dll", "dbghelp.dll",
      "ucrtbase.dll", "msvcp140.dll", "vcruntime140.dll",
      "vcruntime140_1.dll", "msvcr100.dll", "msvcr120.dll",
      "dwmapi.dll", "d3d11.dll", "dxgi.dll", "opengl32.dll"
    ];
    return known.indexOf(value) !== -1 ||
      value.indexOf("api-ms-win-") === 0 ||
      value.indexOf("ext-ms-win-") === 0;
  }

  function inspect(entries) {
    var parsed = [];
    var parseErrors = [];
    (entries || []).forEach(function (entry) {
      var path = String(entry.path || entry.name || "unnamed");
      if (!/\.(dll|exe)$/i.test(path)) return;
      try {
        parsed.push({
          path:path,
          scope:entry.scope || "package",
          pe:parsePE(entry.data)
        });
      } catch (error) {
        if (String(error.message).indexOf("Not a Windows PE file") === -1) {
          parseErrors.push({path:path, message:error.message || String(error)});
        }
      }
    });

    var moduleMap = new Map();
    parsed.forEach(function (entry) {
      var key = basename(entry.path);
      if (!moduleMap.has(key) || entry.scope === "reference") moduleMap.set(key, entry);
    });

    var missingSymbols = [];
    var architectureMismatches = [];
    var externalImports = [];
    parsed.forEach(function (entry) {
      entry.pe.imports.forEach(function (dependency) {
        var target = moduleMap.get(basename(dependency.module));
        if (!target) {
          if (!isWindowsSystemModule(dependency.module)) {
            externalImports.push({
              importer:entry.path,
              module:dependency.module,
              symbols:dependency.symbols.length
            });
          }
          return;
        }

        if (target.pe.machine !== entry.pe.machine) {
          architectureMismatches.push({
            importer:entry.path,
            module:target.path,
            importerArchitecture:entry.pe.architecture,
            dependencyArchitecture:target.pe.architecture
          });
          return;
        }

        var names = new Set(target.pe.exports);
        var ordinals = new Set(target.pe.exportOrdinals);
        dependency.symbols.forEach(function (symbol) {
          var exists = symbol.name !== undefined
            ? names.has(symbol.name)
            : ordinals.has(symbol.ordinal);
          if (!exists) {
            missingSymbols.push({
              importer:entry.path,
              module:dependency.module,
              symbol:symbol.name !== undefined ? symbol.name : "#" + symbol.ordinal
            });
          }
        });
      });
    });

    return {
      parsed:parsed.map(function (entry) {
        return {
          path:entry.path,
          scope:entry.scope,
          architecture:entry.pe.architecture,
          bitness:entry.pe.bitness,
          imports:entry.pe.imports.length,
          exports:entry.pe.exports.length
        };
      }),
      parseErrors:parseErrors,
      missingSymbols:missingSymbols,
      architectureMismatches:architectureMismatches,
      externalImports:externalImports
    };
  }

  return {
    parsePE:parsePE,
    inspect:inspect,
    basename:basename
  };
});
