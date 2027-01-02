export function slugifyBrandName(name, options = {}) {
  const fallback = options?.fallback ?? "brand";
  const maxLength = Number.isSafeInteger(options?.maxLength) && options.maxLength > 0
    ? options.maxLength
    : 80;
  if (typeof name !== "string") {
    return fallback;
  }
  let slug = name
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/-{2,}/g, "-");
  if (slug.length > maxLength) {
    slug = slug.slice(0, maxLength);
    const lastSeparator = slug.lastIndexOf("-");
    if (lastSeparator > 0) {
      slug = slug.slice(0, lastSeparator);
    }
  }
  slug = slug.replace(/^-+|-+$/g, "");
  return slug || fallback;
}

function isWindows(options) {
  return options?.win32 ?? options?.windows ?? false;
}

const UNC_ROOT = /^\/\/(?!\.{1,2}\/)([^/"<>|:*?]+)\/+(?!\.{1,2}(?:\/|$))([^/"<>|:*?]+)(?=\/|$)/;

function withPlatformSeparators(path, options) {
  return isWindows(options) ? path.replace(/\\/g, "/") : path;
}

function hasParentSegment(path, options) {
  return withPlatformSeparators(path, options).split("/").includes("..");
}

export function normalizePathString(path, options = {}) {
  if (typeof path !== "string") {
    return "";
  }
  if (path === "") {
    return "";
  }

  const { root, segments: pathSegments } = splitPath(
    withPlatformSeparators(path, options),
    options,
  );
  const segments = [];
  for (const segment of pathSegments) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (segments.length > 0 && segments[segments.length - 1] !== "..") {
        segments.pop();
      } else if (root === "") {
        segments.push("..");
      }
      continue;
    }
    segments.push(segment);
  }

  return joinPath(root[1] === ":" ? root.toLowerCase() : root, segments);
}

export function isAbsolutePathString(path, options = {}) {
  if (typeof path !== "string" || path.trim() === "") {
    return false;
  }
  if (isWindows(options)) {
    const value = withPlatformSeparators(path, options);
    return /^[a-zA-Z]:\//.test(value) || UNC_ROOT.test(value);
  }
  return path.startsWith("/");
}

export function toNativePath(path, options = {}) {
  return isWindows(options) && isAbsolutePathString(path, options)
    ? path.replace(/\//g, "\\")
    : path;
}

function comparisonKey(path, caseSensitive) {
  return caseSensitive === false ? path.toLowerCase() : path;
}

export function isPathInside(path, root, options = {}) {
  const caseSensitive = options?.caseSensitive ?? !isWindows(options);
  const normalizedPath = normalizePathString(path, options);
  const normalizedRoot = normalizePathString(root, options);
  if (!normalizedPath || !normalizedRoot) {
    return false;
  }
  const child = comparisonKey(normalizedPath, caseSensitive);
  const parent = comparisonKey(normalizedRoot, caseSensitive);
  return child === parent || child.startsWith(parent.endsWith("/") ? parent : `${parent}/`);
}

function firstDefined(object, keys) {
  if (!object || typeof object !== "object") {
    return undefined;
  }
  for (const key of keys) {
    if (object[key] != null && object[key] !== "") {
      return object[key];
    }
  }
  return undefined;
}

function brandId(brand) {
  const value = firstDefined(brand, ["id", "brandId", "brand_id", "uuid"]);
  return value == null ? null : String(value);
}

function brandRoots(brand, options) {
  if (!brand || typeof brand !== "object") {
    return [];
  }
  const roots = [
    ["base", firstDefined(brand, ["basePath", "base_path", "rootPath", "root_path", "root", "path"])],
    ["uploadRoot", firstDefined(brand, ["uploadRoot", "upload_root"])],
    ["downloadRoot", firstDefined(brand, ["downloadRoot", "download_root"])],
  ];
  const seen = new Set();
  const result = [];
  for (const [field, value] of roots) {
    if (typeof value !== "string" || value.trim() === "") {
      continue;
    }
    const normalized = normalizePathString(value, options);
    const key = hasParentSegment(value, options) ? value : normalized;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    result.push({ field, path: value, normalized });
  }
  return result;
}

function splitPath(path, options) {
  let root = "";
  let rest = path;
  if (isWindows(options)) {
    const unc = UNC_ROOT.exec(path);
    const drive = /^([a-zA-Z]:)(?:\/.*)?$/.exec(path);
    if (unc) {
      // The server and share together form the root. Never traverse above it.
      root = `//${unc[1]}/${unc[2]}`;
      rest = path.slice(unc[0].length);
    } else if (drive) {
      root = `${drive[1]}/`;
      rest = path.slice(drive[1].length);
    }
  }
  if (!root && path.startsWith("/")) {
    root = "/";
  }
  if (root) {
    rest = rest.replace(/^\/+/, "");
  }
  return { root, segments: rest === "" || path === "." ? [] : rest.split(/\/+/) };
}

function joinPath(root, segments) {
  const body = segments.join("/");
  if (root !== "") {
    return body === "" ? root : `${root}${root.endsWith("/") ? "" : "/"}${body}`;
  }
  return body === "" ? "." : body;
}

function attemptRealpath(realpathFn, path) {
  try {
    const resolved = realpathFn(path);
    return typeof resolved === "string" && resolved.trim() !== "" ? resolved : null;
  } catch {
    return null;
  }
}

function canonicalPath(path, options) {
  const { realpathFn } = options;
  if (typeof realpathFn !== "function") {
    return normalizePathString(path, options);
  }

  const nativePath = toNativePath(path, options);
  const direct = attemptRealpath(realpathFn, nativePath);
  if (direct !== null && direct !== nativePath) {
    return normalizePathString(direct, options);
  }

  // Probe unresolved parents for paths whose final component does not exist yet.
  const { root, segments } = splitPath(withPlatformSeparators(path, options), options);
  for (let length = segments.length - 1; length >= 0; length -= 1) {
    const ancestor = toNativePath(joinPath(root, segments.slice(0, length)), options);
    const resolvedAncestor = attemptRealpath(realpathFn, ancestor);
    if (resolvedAncestor !== null && resolvedAncestor !== ancestor) {
      return normalizePathString(`${resolvedAncestor}/${segments.slice(length).join("/")}`, options);
    }
  }
  return normalizePathString(path, options);
}

function pathExists(path, existsFn) {
  if (typeof existsFn !== "function") {
    return true;
  }
  try {
    return existsFn(path) === true;
  } catch {
    return false;
  }
}

function sameBrand(a, b) {
  if (!a || !b) {
    return false;
  }
  if (a === b) {
    return true;
  }
  const aId = brandId(a);
  const bId = brandId(b);
  return aId !== null && bId !== null && aId === bId;
}

function isFilesystemRoot(path, options) {
  if (!path) {
    return false;
  }
  if (path === "/") {
    return true;
  }
  return isWindows(options) && /^[a-zA-Z]:\/$/.test(path);
}

function normalizeSharedRoots(options) {
  const raw = options?.sharedRoots ?? options?.nonExclusiveRoots ?? [];
  if (!Array.isArray(raw) || raw.length === 0) {
    return [];
  }
  const seen = new Set();
  const caseSensitive = options?.caseSensitive ?? !isWindows(options);
  const result = [];
  for (const entry of raw) {
    if (typeof entry !== "string" || entry.trim() === "") {
      continue;
    }
    const normalized = normalizePathString(entry, options);
    if (!normalized) {
      continue;
    }
    const canonical = canonicalPath(entry, options);
    const key = comparisonKey(canonical, caseSensitive);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    result.push({ normalized, canonical });
  }
  return result;
}

function brandRootOwnershipIndex(currentBrand, brands, options) {
  const caseSensitive = options?.caseSensitive ?? !isWindows(options);
  const ownersByCanonical = new Map();
  const seenBrands = [];
  const addBrand = (brand, fallbackIndex) => {
    if (!brand || typeof brand !== "object") {
      return;
    }
    if (seenBrands.some((existing) => sameBrand(existing, brand))) {
      return;
    }
    seenBrands.push(brand);
    const ownerKey = brandId(brand) ?? `__anon_${fallbackIndex}`;
    for (const root of brandRoots(brand, options)) {
      const key = comparisonKey(canonicalPath(root.path, options), caseSensitive);
      if (!key) {
        continue;
      }
      let owners = ownersByCanonical.get(key);
      if (!owners) {
        owners = new Set();
        ownersByCanonical.set(key, owners);
      }
      owners.add(ownerKey);
    }
  };
  addBrand(currentBrand, "current");
  let index = 0;
  for (const brand of Array.isArray(brands) ? brands : []) {
    addBrand(brand, index);
    index += 1;
  }
  return ownersByCanonical;
}

function isNonExclusiveRoot(rootNormalized, rootCanonical, sharedRoots, ownersByCanonical, options) {
  if (isFilesystemRoot(rootNormalized, options) || isFilesystemRoot(rootCanonical, options)) {
    return true;
  }
  const caseSensitive = options?.caseSensitive ?? !isWindows(options);
  const canonicalKey = comparisonKey(rootCanonical, caseSensitive);
  if ((ownersByCanonical.get(canonicalKey)?.size ?? 0) > 1) {
    return true;
  }
  for (const shared of sharedRoots) {
    if (
      isPathInside(shared.normalized, rootNormalized, options) ||
      isPathInside(shared.canonical, rootCanonical, options)
    ) {
      return true;
    }
  }
  return false;
}

function currentBrandRootDescriptors(currentBrand, options) {
  return brandRoots(currentBrand, options).map((root) => ({
    field: root.field,
    root: root.normalized,
    canonicalRoot: canonicalPath(root.path, options),
  }));
}

function isCoveredByCurrentBrand(canonicalTarget, otherCanonicalRoot, currentRoots, options) {
  return currentRoots.some(
    (curr) =>
      isPathInside(canonicalTarget, curr.canonicalRoot, options) &&
      isPathInside(curr.canonicalRoot, otherCanonicalRoot, options),
  );
}

function otherBrandRootDescriptors(currentBrand, brands, options) {
  const sharedRoots = normalizeSharedRoots(options);
  const ownersByCanonical = brandRootOwnershipIndex(currentBrand, brands, options);
  const descriptors = [];
  for (const other of Array.isArray(brands) ? brands : []) {
    if (!other || sameBrand(other, currentBrand)) {
      continue;
    }
    for (const root of brandRoots(other, options)) {
      const canonicalRoot = canonicalPath(root.path, options);
      if (isNonExclusiveRoot(root.normalized, canonicalRoot, sharedRoots, ownersByCanonical, options)) {
        continue;
      }
      descriptors.push({
        brand: other,
        brandId: brandId(other),
        field: root.field,
        root: root.normalized,
        canonicalRoot,
      });
    }
  }
  return descriptors;
}

function insideOtherBrandRoot(candidate, canonicalCandidate, descriptors, currentRoots, options) {
  return descriptors.find((descriptor) => {
    const matches =
      isPathInside(candidate, descriptor.root, options) ||
      isPathInside(canonicalCandidate, descriptor.canonicalRoot, options);
    if (!matches) {
      return false;
    }
    return !isCoveredByCurrentBrand(canonicalCandidate, descriptor.canonicalRoot, currentRoots, options);
  });
}

function normalizeResolveOptions(options) {
  if (Array.isArray(options)) {
    return { brands: options };
  }
  return options && typeof options === "object" ? options : {};
}

function candidateKindOrder(purpose) {
  if (purpose === "upload") {
    return ["uploadRoot", "base"];
  }
  if (purpose === "download") {
    return ["downloadRoot", "base"];
  }
  return ["uploadRoot", "downloadRoot", "base"];
}

function rootForKind(brand, kind, options) {
  return brandRoots(brand, options).find((root) => root.field === kind);
}

export function resolvePickerDirectoryDetailed(brand, optionsInput = {}) {
  const options = normalizeResolveOptions(optionsInput);
  const existsFn = options.existsFn;
  const brands = options.brands ?? options.allBrands ?? options.otherBrands ?? [];
  const purpose = String(options.purpose ?? options.kind ?? options.type ?? "").toLowerCase();
  const rejected = [];
  const currentRoots = currentBrandRootDescriptors(brand, options);
  const otherRoots = otherBrandRootDescriptors(brand, brands, options);

  const evaluate = (candidate, source) => {
    if (typeof candidate !== "string" || candidate.trim() === "") {
      rejected.push({ source, candidate: null, reason: "missing" });
      return null;
    }
    if (!isAbsolutePathString(candidate, options)) {
      rejected.push({ source, candidate, reason: "not-absolute" });
      return null;
    }
    const resolved = canonicalPath(candidate, options);
    const normalized = normalizePathString(candidate, options);
    const directory = toNativePath(hasParentSegment(candidate, options) ? resolved : normalized, options);
    if (!pathExists(directory, existsFn)) {
      rejected.push({ source, candidate: directory, reason: "missing" });
      return null;
    }
    const conflict = insideOtherBrandRoot(normalized, resolved, otherRoots, currentRoots, options);
    if (conflict) {
      rejected.push({
        source,
        candidate: normalized,
        canonicalPath: resolved,
        reason: "inside-other-brand-root",
        conflictBrandId: conflict.brandId,
        conflictRoot: conflict.root,
        conflictField: conflict.field,
      });
      return null;
    }
    return { directory, canonicalPath: resolved, source };
  };

  const lastDir = firstDefined(brand, ["lastDir", "last_dir", "pickerLastDir", "picker_last_dir"]);
  const preferred = evaluate(lastDir, "lastDir");
  if (preferred) {
    return { ...preferred, rejected };
  }

  for (const kind of candidateKindOrder(purpose)) {
    const root = rootForKind(brand, kind, options);
    const resolved = evaluate(root?.path, kind);
    if (resolved) {
      return { ...resolved, rejected };
    }
  }

  return { directory: null, canonicalPath: null, source: "none", rejected };
}

export function resolvePickerDirectory(brand, options = {}) {
  return resolvePickerDirectoryDetailed(brand, options).directory;
}

function normalizeDetectArguments(filePath, currentBrand, options) {
  if (filePath && typeof filePath === "object" && !Array.isArray(filePath)) {
    const input = filePath;
    return {
      filePath: input.filePath ?? input.path ?? input.targetPath ?? input.target_path,
      currentBrand: input.currentBrand ?? input.brand ?? null,
      options: input.options ?? input,
    };
  }
  return { filePath, currentBrand, options: options && typeof options === "object" ? options : {} };
}

export function detectCrossBrandFile(filePathInput, currentBrandInput = null, optionsInput = {}) {
  const normalizedInput = normalizeDetectArguments(filePathInput, currentBrandInput, optionsInput);
  const filePath = normalizedInput.filePath;
  const currentBrand = normalizedInput.currentBrand;
  const options = normalizedInput.options;
  if (typeof filePath !== "string" || filePath.trim() === "") {
    return [];
  }

  const canonicalTarget = canonicalPath(filePath, options);
  const lexicalPath = normalizePathString(filePath, options);
  const currentBrandId = brandId(currentBrand);
  const brands = options.brands ?? options.allBrands ?? options.otherBrands ?? [];
  const sharedRoots = normalizeSharedRoots(options);
  const ownersByCanonical = brandRootOwnershipIndex(currentBrand, brands, options);
  const currentRoots = currentBrandRootDescriptors(currentBrand, options);
  const conflicts = [];

  for (const candidateBrand of Array.isArray(brands) ? brands : []) {
    if (!candidateBrand || sameBrand(candidateBrand, currentBrand)) {
      continue;
    }
    const candidateId = brandId(candidateBrand);
    if (currentBrandId !== null && candidateId === currentBrandId) {
      continue;
    }

    const matches = [];
    for (const root of brandRoots(candidateBrand, options)) {
      const canonicalRoot = canonicalPath(root.path, options);
      if (isNonExclusiveRoot(root.normalized, canonicalRoot, sharedRoots, ownersByCanonical, options)) {
        continue;
      }
      const lexicalMatch = isPathInside(lexicalPath, root.normalized, options);
      const canonicalMatch = isPathInside(canonicalTarget, canonicalRoot, options);
      if ((lexicalMatch || canonicalMatch) &&
          !isCoveredByCurrentBrand(canonicalTarget, canonicalRoot, currentRoots, options)) {
        matches.push({
          field: root.field,
          root: root.normalized,
          canonicalRoot,
          lexicalMatch,
          canonicalMatch,
        });
      }
    }

    if (matches.length > 0) {
      matches.sort((a, b) => b.root.length - a.root.length || (a.field < b.field ? -1 : a.field > b.field ? 1 : 0));
      const primary = matches[0];
      conflicts.push({
        brandId: candidateId,
        brandName: candidateBrand.name ?? null,
        filePath: lexicalPath,
        canonicalPath: canonicalTarget,
        brandRoot: primary.root,
        canonicalBrandRoot: primary.canonicalRoot,
        field: primary.field,
        conflictType: "inside-brand-root",
        matchedRoots: matches,
      });
    }
  }

  conflicts.sort((a, b) => {
    const aId = a.brandId ?? "";
    const bId = b.brandId ?? "";
    return aId < bId ? -1 : aId > bId ? 1 : 0;
  });
  return conflicts;
}

export function isCrossBrandFile(filePath, currentBrand, options = {}) {
  return detectCrossBrandFile(filePath, currentBrand, options).length > 0;
}
