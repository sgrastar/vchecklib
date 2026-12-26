#!/usr/bin/env python3
"""Dependency policy gate and report for vchecklib.

    scripts/dependencies.py check     fail if a shipped dependency graph breaks the policy
    scripts/dependencies.py report    print the Markdown dependency report
    scripts/dependencies.py sbom DIR  write one CycloneDX 1.5 SBOM per shipped artifact into DIR

Only *shipped* graphs are inspected: normal dependencies, without dev- and
build-time tooling features. The policy itself is documented in
docs/dependencies/policy.md.

The graphs do not depend on the machine this runs on: the Rust crates and the
CLI are resolved for every target (the union over all platforms), the FFI
library for the targets of the XCFramework. Needs Python 3.11 or newer.
"""
import json
import re
import subprocess
import sys

# Crates that implement credential formats or protocols. vchecklib implements
# these itself; none may appear anywhere in a shipped graph.
VC_IMPLEMENTATIONS = [
    r"ssi(-.*)?", r"didkit", r"did[-_].*", r"identity[-_].*", r"iota.*", r"isomdl", r"mdoc.*",
    r"sd[-_]jwt.*", r"sdjwt.*", r"oid4vc.*", r"openid4vp.*", r"openid.*", r"jsonwebtoken", r"josekit",
    r"jose.*", r"jwt.*", r"biscuit", r"coset", r"cose.*", r"json[-_]ld.*", r"vc[-_].*", r"aries.*", r"askar.*",
]
# I/O, runtimes and storage. The SDK is I/O-free: the host supplies these.
IO_AND_RUNTIME = [
    r"tokio.*", r"async-std", r"smol", r"futures(-.*)?", r"reqwest", r"hyper.*", r"ureq", r"curl.*", r"isahc",
    r"surf", r"h2", r"rustls.*", r"native-tls", r"openssl.*", r"rusqlite", r"sqlx.*", r"diesel.*", r"sled",
    r"redb",
]
# The core additionally stays free of any concrete crypto backend and of FFI.
CORE_ONLY = [r"ring", r"aws-lc.*", r"uniffi.*", r"rand.*", r"getrandom"]

# Source distributions are resolved for every platform.
ALL_TARGETS = ["--target", "all"]
# The XCFramework: scripts/build-xcframework.sh builds exactly these.
APPLE_TARGETS = [
    "--target", "aarch64-apple-ios", "--target", "aarch64-apple-ios-sim", "--target", "x86_64-apple-ios",
    "--target", "aarch64-apple-darwin",
]
FFI = APPLE_TARGETS

GRAPHS = [
    # (title, package, cargo feature and target arguments, forbidden pattern groups)
    ("vchecklib-core (all features)", "vchecklib-core", ["--all-features", *ALL_TARGETS],
     VC_IMPLEMENTATIONS + IO_AND_RUNTIME + CORE_ONLY),
    ("vchecklib-core (no default features)", "vchecklib-core", ["--no-default-features", *ALL_TARGETS],
     VC_IMPLEMENTATIONS + IO_AND_RUNTIME + CORE_ONLY + [r"minicbor.*", r"x509-cert", r"der.*", r"miniz.*"]),
    ("vchecklib (default features)", "vchecklib", ALL_TARGETS, VC_IMPLEMENTATIONS + IO_AND_RUNTIME + [r"uniffi.*"]),
    ("vchecklib (all features)", "vchecklib", ["--all-features", *ALL_TARGETS],
     VC_IMPLEMENTATIONS + IO_AND_RUNTIME + [r"uniffi.*"]),
    ("vchecklib-cli", "vchecklib-cli", ALL_TARGETS, VC_IMPLEMENTATIONS + IO_AND_RUNTIME + [r"uniffi.*"]),
    ("vchecklib-ffi (as shipped in the XCFramework)", "vchecklib-ffi", FFI, VC_IMPLEMENTATIONS + IO_AND_RUNTIME),
]
WORKSPACE = {"vchecklib", "vchecklib-core", "vchecklib-crypto", "vchecklib-cli", "vchecklib-ffi"}
# Licenses accepted for shipped dependencies (SPDX identifiers).
ALLOWED_LICENSES = {
    "MIT", "Apache-2.0", "ISC", "BSD-3-Clause", "BSD-2-Clause", "Unicode-3.0", "Zlib", "BlueOak-1.0.0",
    "Unlicense", "0BSD", "CC0-1.0", "MPL-2.0",
}


def cargo(*args):
    return subprocess.run(["cargo", *args], check=True, capture_output=True, text=True).stdout


def graph(package, features):
    """Unique (name, version) pairs of the shipped graph: what is linked, and
    what runs at compile time (build scripts, proc macros and their crates).

    The result must not depend on the machine that runs this. A graph for
    every target does not. One for named targets would: `cargo tree` resolves
    compile-time crates for the host, so a Linux host adds `linux-raw-sys`
    (below a build dependency) where macOS, the only host that can build the
    XCFramework, does not. For such a graph the linked crates are those of
    the named targets, and the compile-time crates are those that are linked
    on no platform at all. A crate that a build script uses on some other
    host and that is also linked on some other platform is not listed."""
    if "all" in features:
        return tree(package, features)
    anywhere = [*features[:features.index("--target")], *ALL_TARGETS]
    linked = set(parse_runtime(package, features))
    compile_time = set(tree(package, anywhere)) - set(parse_runtime(package, anywhere))
    return sorted(linked | compile_time)


def tree(package, features):
    out = cargo("tree", "--locked", "-p", package, *features, "-e", "normal,build", "--prefix", "none",
                "--format", "{p}")
    found = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            found.add((parts[0], parts[1][1:]))
    return sorted(found)


def metadata():
    packages = json.loads(cargo("metadata", "--locked", "--format-version", "1"))["packages"]
    return {(p["name"], p["version"]): p for p in packages}


def license_ok(expression):
    if not expression:
        return False
    # Accept when at least one alternative of every AND-clause is allowed.
    clauses = re.split(r"\s+AND\s+", expression.replace("(", "").replace(")", ""))
    return all(any(alt.strip() in ALLOWED_LICENSES for alt in re.split(r"\s+OR\s+|/", clause))
               for clause in clauses)


def check():
    meta = metadata()
    failed = False
    for title, package, features, forbidden in GRAPHS:
        pattern = re.compile("^(" + "|".join(forbidden) + ")$")
        crates = graph(package, features)
        external = [c for c in crates if c[0] not in WORKSPACE]
        bad = [name for name, _ in external if pattern.match(name)]
        unlicensed = [f"{n} ({meta[(n, v)].get('license')})" for n, v in external
                      if (n, v) in meta and not license_ok(meta[(n, v)].get("license"))]
        status = "ok" if not bad and not unlicensed else "FAILED"
        print(f"{status:6} {title}: {len(external)} external crates")
        for name in bad:
            print(f"       forbidden dependency: {name}")
            failed = True
        for entry in unlicensed:
            print(f"       license not on the allow list: {entry}")
            failed = True
    return 1 if failed else 0


def report():
    meta = metadata()
    print("# Dependency report\n")
    print("Generated by `scripts/dependencies.py report`. Do not edit by hand.\n")
    print("Shipped graphs only: normal and build dependencies, without development tooling.")
    print("Proc-macro and build-script crates run at compile time and are not linked into the")
    print("shipped binary; they are marked *build*.\n")
    for title, package, features, _ in GRAPHS:
        crates = [c for c in graph(package, features) if c[0] not in WORKSPACE]
        runtime = set(parse_runtime(package, features))
        print(f"## {title}\n")
        print(f"{len(crates)} external crates.\n")
        if not crates:
            continue
        print("| Crate | Version | License | Kind |")
        print("|---|---|---|---|")
        for name, version in crates:
            info = meta.get((name, version), {})
            kind = "runtime" if (name, version) in runtime else "build"
            print(f"| {name} | {version} | {info.get('license') or 'unknown'} | {kind} |")
        print()
    return 0


def parse_runtime(package, features):
    """Crates linked into the shipped binary: the normal-dependency tree with
    the subtrees of proc-macro crates (which run in the compiler) pruned."""
    # --no-dedupe: a crate first met below a proc macro and met again as a
    # normal dependency must have its own dependencies walked there as well.
    out = cargo("tree", "--locked", "-p", package, *features, "-e", "normal", "--no-dedupe", "--prefix", "depth",
                "--format", " {p}")
    skip_below = None
    for line in out.splitlines():
        match = re.match(r"(\d+) (\S+) v(\S+)", line)
        if not match:
            continue
        depth = int(match.group(1))
        if skip_below is not None:
            if depth > skip_below:
                continue
            skip_below = None
        if "(proc-macro)" in line:
            skip_below = depth
            continue
        yield (match.group(2), match.group(3))


# Artifacts that are shipped, each with its own SBOM.
SBOMS = [
    ("vchecklib", "vchecklib", ["--all-features", *ALL_TARGETS], "library",
     "the Rust SDK with every feature enabled, for every target platform"),
    ("vchecklib-cli", "vchecklib-cli", ALL_TARGETS, "application",
     "the vchecklib command line tool, for every target platform"),
    ("vchecklib-ffi", "vchecklib-ffi", FFI, "library",
     "the core as linked into the XCFramework (iOS, iOS Simulator, macOS)"),
]


def sbom(directory):
    """CycloneDX 1.5 JSON. Deterministic: no timestamp and no serial number,
    so the committed files change only when the dependency graph does."""
    import os
    import tomllib

    meta = metadata()
    with open("Cargo.lock", "rb") as lock:
        checksums = {(p["name"], p["version"]): p.get("checksum") for p in tomllib.load(lock)["package"]}
    os.makedirs(directory, exist_ok=True)
    for stale in os.listdir(directory):
        if stale.endswith(".cdx.json"):
            os.remove(os.path.join(directory, stale))

    def component(name, version, kind, scope=None):
        info = meta.get((name, version), {})
        entry = {
            "type": kind,
            "bom-ref": f"pkg:cargo/{name}@{version}",
            "name": name,
            "version": version,
            "purl": f"pkg:cargo/{name}@{version}",
        }
        if scope:
            entry["scope"] = scope
        if info.get("license"):
            entry["licenses"] = [{"expression": info["license"].replace("/", " OR ")}]
        if checksums.get((name, version)):
            entry["hashes"] = [{"alg": "SHA-256", "content": checksums[(name, version)]}]
        return entry

    for artifact, package, features, kind, description in SBOMS:
        crates = graph(package, features)
        runtime = set(parse_runtime(package, features))
        version = next(v for n, v in crates if n == package)
        root = component(package, version, kind)
        root["description"] = description
        components = [
            # "required": reachable through normal dependencies, so it can be
            # linked into the artifact. "excluded": reachable only through
            # proc macros and build scripts, which run at build time.
            component(n, v, "library", "required" if (n, v) in runtime else "excluded")
            for n, v in crates
            if (n, v) != (package, version)
        ]
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "component": root,
                "tools": [{"name": "scripts/dependencies.py"}],
            },
            # A flat inventory. No "dependencies" section: listing everything
            # below the artifact would present transitive crates as direct.
            "components": components,
        }
        path = os.path.join(directory, f"{artifact}.cdx.json")
        with open(path, "w") as out:
            json.dump(document, out, indent=2)
            out.write("\n")
        print(f"{path}: {len(components)} components")
    return 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "check":
        sys.exit(check())
    if command == "report":
        sys.exit(report())
    if command == "sbom" and len(sys.argv) > 2:
        sys.exit(sbom(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
