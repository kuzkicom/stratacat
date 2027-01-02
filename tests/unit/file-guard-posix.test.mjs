import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import {
  detectCrossBrandFile,
  isAbsolutePathString,
  isPathInside,
  normalizePathString,
  resolvePickerDirectory,
  resolvePickerDirectoryDetailed,
  slugifyBrandName,
} from "../../overlay/browser/components/brandbrowser/core/BrandFileGuardLogic.mjs";

const current = { id: "current", uploadRoot: "/current" };
const other = { id: "other", downloadRoot: "/other" };

test("null options use the default POSIX path and slug rules", () => {
  const path = "/other/..\\public";
  assert.equal(normalizePathString(path, null), path);
  assert.equal(isAbsolutePathString("C:\\other", null), false);
  assert.equal(isPathInside(path, "/other", null), true);
  assert.equal(isPathInside(path, "/Other", null), false);
  assert.equal(slugifyBrandName("My Brand", null), "my-brand");
});

test("POSIX containment preserves literal backslashes next to parent segments", () => {
  for (const path of ["/other/..\\public", "/other/\\..\\..\\public", "/other/dir\\.."]) {
    assert.equal(normalizePathString(path), path);
    assert.equal(isPathInside(path, other.downloadRoot), true);
    const [match] = detectCrossBrandFile(path, current, { brands: [other] });
    assert.equal(match.filePath, path);
    assert.equal(match.canonicalPath, path);
    assert.equal(match.brandId, other.id);
  }
  assert.equal(isPathInside("/other\\sibling/file", other.downloadRoot), false);
  assert.equal(normalizePathString("/other/x\\y/../z"), "/other/z");
});

test("POSIX brand roots and picker directories can contain literal backslashes", () => {
  const brand = { ...other, downloadRoot: "/vol/other\\private" };
  const path = brand.downloadRoot + "/docs";
  const result = resolvePickerDirectoryDetailed({ ...current, lastDir: path }, {
    brands: [brand],
    caseSensitive: false,
  });
  assert.equal(result.directory, current.uploadRoot);
  assert.equal(result.rejected[0].conflictRoot, brand.downloadRoot);
  assert.equal(resolvePickerDirectoryDetailed({ ...current, lastDir: "/vol/other/private" }, {
    brands: [brand],
  }).source, "lastDir");
});

test("canonical parent lookup preserves POSIX ancestor names and missing tails", () => {
  const link = "/current/link\\name";
  const tail = "/new\\dir/..\\public";
  const options = {
    brands: [other],
    realpathFn(path) {
      if (path === link) {
        return other.downloadRoot;
      }
      throw new Error("unresolved");
    },
  };
  const [match] = detectCrossBrandFile(link + tail, current, options);
  assert.equal(match.canonicalPath, other.downloadRoot + tail);
  assert.equal(match.matchedRoots[0].lexicalMatch, false);
  assert.equal(match.matchedRoots[0].canonicalMatch, true);
});

test("drive and UNC paths require Windows semantics", () => {
  for (const path of ["C:\\other\\dir", "\\\\server\\share\\dir"]) {
    assert.equal(isAbsolutePathString(path), false);
    assert.equal(isAbsolutePathString(path, { win32: true }), true);
  }
  const brand = { ...other, downloadRoot: "C:\\Other" };
  const [match] = detectCrossBrandFile("c:\\other\\dir\\..\\file", current, {
    win32: true,
    brands: [brand],
  });
  assert.equal(match.brandId, other.id);
  assert.equal(match.filePath, "c:/other/file");
});


function loadFileGuard(globals) {
  const url = new URL(
    "../../overlay/browser/components/brandbrowser/BrandFileGuard.sys.mjs",
    import.meta.url,
  );
  const source = readFileSync(url, "utf8")
    .replace(/^import\s+[\s\S]*?from\s+"[^"]+";\n/gm, "")
    .replace(/^export\s+/gm, "");
  return vm.runInNewContext(
    source + "\n({ BrandFileGuard, ensureBrandRoots, ensureBrandUploadRoot, ensureBrandDownloadRoot })",
    {
      ChromeUtils: { generateQI: () => () => {} },
      Ci: {
        nsIFile: { DIRECTORY_TYPE: 1 },
        nsIFilePicker: { modeOpen: 0, modeSave: 1, modeGetFolder: 2, modeOpenMultiple: 3 },
        nsIPromptService: { STD_OK_CANCEL_BUTTONS: 1, BUTTON_POS_1_DEFAULT: 2 },
      },
      Cr: {
        NS_ERROR_FILE_NOT_FOUND: 0x80520012,
        NS_ERROR_FILE_TARGET_DOES_NOT_EXIST: 0x80520006,
      },
      console,
      detectCrossBrandFile,
      resolvePickerDirectory,
      ...globals,
    },
    { filename: url.pathname },
  );
}

test("async brand root helpers create private upload and download roots", async () => {
  const directories = new Set();
  const modes = new Map();
  const calls = [];
  class FakeFile {
    constructor(path) {
      this.path = path;
    }
    exists() {
      return directories.has(this.path);
    }
    isDirectory() {
      return directories.has(this.path);
    }
    isSymlink() {
      return false;
    }
    get permissions() {
      return modes.get(this.path);
    }
    set permissions(mode) {
      modes.set(this.path, mode);
    }
  }
  const io = {
    async makeDirectory(path, options) {
      calls.push([path, options]);
      if (!directories.has(path)) {
        directories.add(path);
        modes.set(path, options.permissions);
      }
    },
    async stat(path) {
      return { permissions: modes.get(path) };
    },
  };
  const catalog = {
    getCachedBrand: () => null,
    isDeletionPendingCached: () => false,
  };
  const guard = loadFileGuard({
    BrandCatalog: catalog,
    FileUtils: { File: FakeFile },
    IOUtils: io,
    PathUtils: {
      profileDir: "/profile",
      join: (...parts) => parts.join("/"),
      parent: path => path.slice(0, path.lastIndexOf("/")) || "/",
    },
    Services: { appinfo: { OS: "Linux" } },
    toNativePath: path => path,
  });

  const roots = await guard.ensureBrandRoots("brand-1");
  assert.equal(roots.uploadRoot, "/profile/brand-files/brand-1/upload_root");
  assert.equal(roots.downloadRoot, "/profile/brand-files/brand-1/download_root");
  assert.equal(JSON.stringify(calls), JSON.stringify([
    ["/profile/brand-files/brand-1/upload_root", {
      createAncestors: true,
      ignoreExisting: true,
      permissions: 0o700,
    }],
    ["/profile/brand-files/brand-1/download_root", {
      createAncestors: true,
      ignoreExisting: true,
      permissions: 0o700,
    }],
  ]));
  assert.equal(modes.get("/profile/brand-files/brand-1/upload_root"), 0o700);
  assert.equal(modes.get("/profile/brand-files/brand-1/download_root"), 0o700);

  modes.set("/profile/brand-files/brand-1/upload_root", 0o755);
  await guard.ensureBrandUploadRoot("brand-1");
  assert.equal(modes.get("/profile/brand-files/brand-1/upload_root"), 0o700);
  await guard.ensureBrandDownloadRoot("brand-1");
});

test("async brand root helpers use cached custom roots and reject deleting brands", async () => {
  const calls = [];
  class FakeFile {
    constructor(path) {
      this.path = path;
    }
    exists() { return true; }
    isDirectory() { return true; }
    isSymlink() { return false; }
    get permissions() { return 0o700; }
  }
  const brand = {
    uuid: "brand-custom",
    uploadDir: "/custom/uploads",
    downloadDir: "/custom/downloads",
  };
  let deleting = false;
  const guard = loadFileGuard({
    BrandCatalog: {
      getCachedBrand: () => brand,
      isDeletionPendingCached: () => deleting,
    },
    FileUtils: { File: FakeFile },
    IOUtils: {
      async makeDirectory(path, options) {
        calls.push([path, options]);
      },
      async stat() {
        return { permissions: 0o700 };
      },
    },
    PathUtils: {
      profileDir: "/profile",
      join: (...parts) => parts.join("/"),
    },
    Services: { appinfo: { OS: "Linux" } },
    toNativePath: path => path,
  });
  const roots = await guard.ensureBrandRoots("brand-custom");
  assert.equal(roots.uploadRoot, "/custom/uploads");
  assert.equal(roots.downloadRoot, "/custom/downloads");
  assert.equal(JSON.stringify(calls.map(([path]) => path)), JSON.stringify(["/custom/uploads", "/custom/downloads"]));
  deleting = true;
  await assert.rejects(guard.ensureBrandRoots("brand-custom"), /deleted brand/);
});

test("shared roots, broader ancestor roots, and OS shared directories do not trigger false cross-profile conflicts", () => {
  const shared = "/home/user/SharedDrops";
  const brandA = {
    id: "a",
    name: "Profile A",
    uploadRoot: "/home/user/.stratacat/profile/brand-files/a/upload_root",
    downloadRoot: shared,
  };
  const brandB = {
    id: "b",
    name: "Profile B",
    uploadRoot: "/home/user/.stratacat/profile/brand-files/b/upload_root",
    downloadRoot: shared,
  };

  // Equal root shared by current and another brand is not exclusive to brandB.
  assert.deepEqual(
    detectCrossBrandFile(`${shared}/report.pdf`, brandA, { brands: [brandA, brandB] }),
    [],
  );
  assert.equal(
    resolvePickerDirectoryDetailed({ ...brandA, lastDir: shared }, {
      brands: [brandA, brandB],
      purpose: "upload",
    }).directory,
    shared,
  );

  // Two other brands sharing a folder cannot claim exclusive ownership over it.
  const brandC = {
    id: "c",
    name: "Profile C",
    uploadRoot: "/home/user/.stratacat/profile/brand-files/c/upload_root",
    downloadRoot: "/home/user/.stratacat/profile/brand-files/c/download_root",
  };
  assert.deepEqual(
    detectCrossBrandFile(`${shared}/report.pdf`, brandC, { brands: [brandA, brandB, brandC] }),
    [],
  );

  // A broader ancestor root on another brand does not override current brand's more specific root.
  const broadOther = {
    id: "broad",
    name: "Broad Profile",
    downloadRoot: "/home/user",
  };
  assert.deepEqual(
    detectCrossBrandFile(
      `${brandA.uploadRoot}/invoice.pdf`,
      brandA,
      { brands: [brandA, broadOther] },
    ),
    [],
  );
  assert.equal(
    resolvePickerDirectoryDetailed(brandA, {
      brands: [brandA, broadOther],
      purpose: "upload",
    }).directory,
    brandA.uploadRoot,
  );

  // Conversely, a dedicated child root owned by another brand inside current's broader root still conflicts.
  const broadCurrent = { id: "work", name: "Work", uploadRoot: "/work" };
  const nestedOther = { id: "client-b", name: "Client B", uploadRoot: "/work/client-b" };
  const [nestedConflict] = detectCrossBrandFile(
    "/work/client-b/secret.txt",
    broadCurrent,
    { brands: [broadCurrent, nestedOther] },
  );
  assert.equal(nestedConflict?.brandId, "client-b");
  assert.equal(nestedConflict?.brandRoot, "/work/client-b");

  // OS shared directories (and their ancestors like /home/user or /) are non-exclusive even on a single brand,
  // while dedicated subdirectories inside them remain protected.
  const sharedRoots = ["/home/user", "/home/user/Downloads", "/home/user/Pictures", "/tmp"];
  const legacyPollutedB = {
    id: "legacy-b",
    name: "Legacy B",
    uploadRoot: "/home/user/.stratacat/profile/brand-files/legacy-b/upload_root",
    downloadRoot: "/home/user/Downloads",
  };
  const dedicatedSubdirB = {
    id: "dedicated-b",
    name: "Dedicated B",
    downloadRoot: "/home/user/Downloads/DedicatedB",
  };
  assert.deepEqual(
    detectCrossBrandFile("/home/user/Downloads/photo.png", brandC, {
      brands: [brandC, legacyPollutedB],
      sharedRoots,
    }),
    [],
  );
  assert.deepEqual(
    detectCrossBrandFile("/home/user/Documents/file.txt", brandC, {
      brands: [brandC, { id: "root-owner", name: "Root", downloadRoot: "/" }],
      sharedRoots,
    }),
    [],
  );
  const [dedicatedConflict] = detectCrossBrandFile(
    "/home/user/Downloads/DedicatedB/private.pdf",
    brandC,
    { brands: [brandC, dedicatedSubdirB], sharedRoots },
  );
  assert.equal(dedicatedConflict?.brandId, "dedicated-b");
});

test("BrandFileGuard separates downloadLastDir from download_root and ignores OS shared folders and deleting brands", async () => {
  const dirs = new Set([
    "/home/user",
    "/home/user/Downloads",
    "/home/user/Projects",
    "/home/user/Projects/assets",
    "/profile/brand-files/a/upload_root",
    "/profile/brand-files/a/download_root",
    "/profile/brand-files/b/upload_root",
    "/profile/brand-files/b/download_root",
    "/profile/brand-files/deleting/download_root",
  ]);
  const brands = new Map([
    ["a", {
      uuid: "a",
      name: "Profile A",
      userContextId: 6,
      uploadDir: "/profile/brand-files/a/upload_root",
      downloadDir: "/profile/brand-files/a/download_root",
      uploadLastDir: null,
      downloadLastDir: null,
    }],
    ["b", {
      uuid: "b",
      name: "Profile B",
      userContextId: 7,
      uploadDir: "/profile/brand-files/b/upload_root",
      downloadDir: "/home/user/Downloads",
      uploadLastDir: null,
      downloadLastDir: null,
    }],
    ["deleting", {
      uuid: "deleting",
      name: "Deleting Profile",
      userContextId: 8,
      uploadDir: "/profile/brand-files/deleting/upload_root",
      downloadDir: "/profile/brand-files/deleting/download_root",
      deletionState: "deleting",
    }],
  ]);
  const fileLocationUpdates = [];
  const prompts = [];

  class FakeFile {
    constructor(path) {
      this.path = path;
    }
    exists() {
      return dirs.has(this.path) || this.path.endsWith(".png") || this.path.endsWith(".pdf");
    }
    isDirectory() {
      return dirs.has(this.path);
    }
    isSymlink() {
      return false;
    }
    normalize() {}
    append(leaf) {
      this.path = `${this.path.replace(/\/$/, "")}/${leaf}`;
    }
    create() {
      dirs.add(this.path);
    }
    get leafName() {
      return this.path.slice(this.path.lastIndexOf("/") + 1);
    }
    get parent() {
      const idx = this.path.lastIndexOf("/");
      return idx > 0 ? new FakeFile(this.path.slice(0, idx)) : null;
    }
  }

  function makeBag(paths, userContextId = 6, mode = 0) {
    const props = new Map([
      ["userContextId", userContextId],
      ["mode", mode],
      ["paths", paths],
      ["cancelled", false],
      ["handled", false],
    ]);
    return {
      getPropertyAsUint32: key => props.get(key),
      getPropertyAsInt32: key => props.get(key),
      getPropertyAsAString: key => props.get(key),
      getPropertyAsBool: key => props.get(key),
      setPropertyAsBool: (key, val) => props.set(key, val),
    };
  }

  const guard = loadFileGuard({
    BrandCatalog: {
      getCachedBrands: () => [...brands.values()],
      getCachedBrand: uuid => brands.get(uuid) ?? null,
      getCachedBrandByContextId: id => [...brands.values()].find(b => b.userContextId === id) ?? null,
      isDeletionPendingCached: id => {
        const b = brands.get(id) ?? [...brands.values()].find(x => x.userContextId === id);
        return Boolean(b?.deletionState);
      },
      async setBrandFileLocations(uuid, locations) {
        fileLocationUpdates.push({ uuid, locations });
        const cur = brands.get(uuid);
        if (cur) {
          brands.set(uuid, { ...cur, ...locations });
        }
        return brands.get(uuid);
      },
    },
    FileUtils: { File: FakeFile },
    IOUtils: {
      async makeDirectory(path) { dirs.add(path); },
      async stat() { return { permissions: 0o700 }; },
    },
    PathUtils: {
      profileDir: "/profile",
      join: (...parts) => parts.join("/"),
      parent: path => path.slice(0, path.lastIndexOf("/")) || "/",
    },
    Services: {
      appinfo: { OS: "Linux" },
      dirsvc: {
        get(key) {
          const map = {
            Home: "/home/user",
            DfltDwnld: "/home/user/Downloads",
            Desk: "/home/user/Desktop",
            Docs: "/home/user/Documents",
            Pict: "/home/user/Pictures",
            TmpD: "/tmp",
            ProfD: "/profile",
          };
          if (!(key in map)) {
            throw new Error(`unknown dirsvc key ${key}`);
          }
          return new FakeFile(map[key]);
        },
      },
      wm: { getMostRecentBrowserWindow: () => null },
      prompt: {
        confirmEx(_win, title, message) {
          prompts.push({ title, message });
          return 1; // Cancel
        },
      },
    },
    toNativePath: path => path,
  });

  // 1. Legacy polluted download_root=/home/user/Downloads on Profile B must NOT trigger a notice when Profile A uploads from ~/Downloads.
  const bagDownloads = makeBag("/home/user/Downloads/cat.png", 6, 0);
  assert.equal(guard.BrandFileGuard.validateFilePicker(bagDownloads, "6:upload"), true);
  assert.equal(prompts.length, 0);
  assert.equal(bagDownloads.getPropertyAsBool("cancelled"), false);

  // 2. Saving a file via DownloadLastDir in Profile B to /home/user/Projects/assets must NOT overwrite Profile B's downloadDir
  // and must NOT cause Profile A uploading from /home/user/Projects/assets to prompt.
  await guard.BrandFileGuard.setLastDownloadDirectory(7, new FakeFile("/home/user/Projects/assets"));
  assert.equal(brands.get("b").downloadDir, "/home/user/Downloads");
  assert.equal(guard.BrandFileGuard.getLastDownloadDirectory(7).path, "/home/user/Projects/assets");
  const bagAssets = makeBag("/home/user/Projects/assets/logo.png", 6, 0);
  assert.equal(guard.BrandFileGuard.validateFilePicker(bagAssets, "6:upload"), true);
  assert.equal(prompts.length, 0);

  // 3. A deletion-pending profile must NOT trigger cross-profile upload notices.
  const bagDeleting = makeBag("/profile/brand-files/deleting/download_root/old.pdf", 6, 0);
  assert.equal(guard.BrandFileGuard.validateFilePicker(bagDeleting, "6:upload"), true);
  assert.equal(prompts.length, 0);

  // 4. Uploading from Profile B's actual private upload_root STILL prompts and explains which folder matched.
  const bagPrivateB = makeBag("/profile/brand-files/b/upload_root/secret.pdf", 6, 0);
  assert.equal(guard.BrandFileGuard.validateFilePicker(bagPrivateB, "6:upload"), false);
  assert.equal(prompts.length, 1);
  assert.match(prompts[0].message, /Profile B/);
  assert.match(prompts[0].message, /\/profile\/brand-files\/b\/upload_root/);
  assert.equal(bagPrivateB.getPropertyAsBool("cancelled"), true);
});
