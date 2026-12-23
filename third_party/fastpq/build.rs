//! Compiles the vendored fastpq (`upstream/`) into a static library, with the
//! options and steps of its Makefile. Differences, for reproducible builds:
//! sources are taken in sorted order, `-O2` always wins over `CFLAGS`, and no
//! debug information is generated.
//!
//! No network access. Needs a gcc-compatible C compiler (found by the `cc`
//! crate, so `CC`, `CC_<target>` and the usual cross prefixes work) and, for
//! the x86-64 assembly build, `awk`.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// Whether upstream has assembly for this target (the condition of
/// `upstream/c/edge.h`). Everything else gets the portable C.
fn has_assembly(arch: &str) -> bool {
    let cfg = |name: &str| env::var(name).unwrap_or_default();
    matches!(arch, "x86_64" | "aarch64")
        && cfg("CARGO_CFG_TARGET_FAMILY") == "unix"
        && cfg("CARGO_CFG_TARGET_ENDIAN") == "little"
        && cfg("CARGO_CFG_TARGET_POINTER_WIDTH") == "64"
}

/// The files of `dir` with this extension, sorted.
fn sources(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == extension))
        .collect();
    files.sort();
    files
}

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("cannot run {command:?}: {e}"));
    assert!(status.success(), "{command:?}: {status}");
}

struct Compiler {
    tool: cc::Tool,
    flags: Vec<String>,
}

impl Compiler {
    /// `how` is `-c` or `-S`. Runs in `upstream/`, with relative paths.
    fn compile(&self, how: &str, extra: &[&str], source: &Path, output: &Path) {
        let mut command = Command::new(self.tool.path());
        command
            .current_dir("upstream")
            // CFLAGS, without debug information (it would embed paths, and
            // `loads.awk` output cannot be assembled with it).
            .args(self.tool.args().iter().filter(|arg| {
                arg.to_str()
                    .is_none_or(|a| !a.starts_with("-g") || a.starts_with("-gcc"))
            }))
            .args(&self.flags)
            .args(extra)
            .args([how, "-o"])
            .arg(output)
            .arg(source);
        run(&mut command);
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=upstream");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let asm = env::var_os("CARGO_FEATURE_PORTABLE").is_none() && has_assembly(&arch);

    let mut build = cc::Build::new();
    build.no_default_flags(true).warnings(false);
    let supported = |candidates: &[&'static str]| -> Vec<&'static str> {
        candidates
            .iter()
            .copied()
            .filter(|flag| build.is_flag_supported(flag).unwrap_or(false))
            .collect()
    };
    // Stack frames span many pages, so each page is probed. gcc for AArch64
    // assumes 64 KiB guards otherwise.
    let probes = supported(&[
        "-fstack-clash-protection",
        "--param=stack-clash-protection-guard-size=12",
    ]);
    // For target_avx*.c and target_zen.c (upstream/README.md, "Requirements").
    let unshared = supported(&["-fno-gcse", "--param=max-cse-insns=1"]);
    let fixed = supported(&["-ffixed-r11", "-ffixed-xmm15"]);

    let mut flags = vec!["-O2"];
    flags.extend(probes);
    flags.extend([
        "-std=c11",
        "-fwrapv",
        "-D_DEFAULT_SOURCE",
        "-fPIC",
        "-fno-lto",
        "-Iinclude",
        "-Ic",
        "-Iasm/include",
        "-Wa,-Iasm/include",
    ]);
    if !asm {
        flags.push("-DFASTPQ_NO_ASM");
    }
    if arch == "aarch64" {
        flags.push("-ffixed-x18");
    }
    let compiler = Compiler {
        tool: build.get_compiler(),
        flags: flags.into_iter().map(String::from).collect(),
    };

    let upstream = Path::new("upstream");
    let mut files = sources(&upstream.join("c"), "c");
    if asm {
        files.extend(sources(&upstream.join("asm").join(&arch), "S"));
    }
    let build_object = |file: &PathBuf| -> PathBuf {
        let source = file.strip_prefix(upstream).unwrap();
        let name = file.file_stem().unwrap().to_str().unwrap();
        let object = out.join(format!("{name}.o"));
        let vector_target = name.starts_with("target_avx") || name == "target_zen";
        if asm && arch == "x86_64" && vector_target {
            // Compiled C of the assembly targets goes through loads.awk.
            let extra: Vec<_> = unshared.iter().chain(&fixed).copied().collect();
            let compiled = out.join(format!("{name}.compiled.s"));
            compiler.compile("-S", &extra, source, &compiled);
            let rewritten = out.join(format!("{name}.s"));
            let mut awk = Command::new("awk");
            awk.args([
                "-v",
                if fixed.len() == 2 {
                    "fixed=1"
                } else {
                    "fixed=0"
                },
            ])
            .arg("-f")
            .arg(upstream.join("tools/loads.awk"))
            .arg(&compiled)
            .stdout(fs::File::create(&rewritten).unwrap());
            run(&mut awk);
            compiler.compile("-c", &["-w"], &rewritten, &object);
        } else {
            compiler.compile("-c", &[], source, &object);
        }
        object
    };
    // Cargo's job limit, one compiler per thread; the order stays sorted.
    let jobs = env::var("NUM_JOBS").ok().and_then(|n| n.parse().ok());
    let next = AtomicUsize::new(0);
    let mut objects: Vec<(usize, PathBuf)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs.unwrap_or(1).clamp(1, files.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(file) = files.get(i) else {
                            return done;
                        };
                        done.push((i, build_object(file)));
                    }
                })
            })
            .collect();
        let done = workers.into_iter().map(|worker| worker.join().unwrap());
        done.flatten().collect()
    });
    objects.sort();
    let objects = objects.into_iter().map(|(_, object)| object);

    let library = out.join("libx1_fastpq.a");
    let _ = fs::remove_file(&library);
    // D: no timestamps, owners or modes in the archive.
    run(build.get_archiver().arg("rcsD").arg(&library).args(objects));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=x1_fastpq");
}
