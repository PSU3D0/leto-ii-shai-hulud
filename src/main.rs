use anyhow::{Context, Result, bail};
use clap::{ArgAction, Parser, ValueEnum};
use console::{Emoji, style};
use fs_err as fs;
use ignore::{WalkBuilder, WalkState};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use pathdiff::diff_paths;
use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

const VERSION: &str = "0.1.0";

/// SHA256 IoC from your bash script
const MALICIOUS_HASH: &str = "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09";

/// Known “compromised namespaces” warning set (medium risk),
/// copied from your bash script notes.
static COMPROMISED_NAMESPACES: &[&str] = &[
    "@crowdstrike",
    "@art-ws",
    "@ngx",
    "@ctrl",
    "@nativescript-community",
    "@ahmedhfarag",
    "@operato",
    "@teselagen",
    "@things-factory",
    "@hestjs",
    "@nstudio",
];

/// Default dir/component excludes inside repos (kept small; we double-check in code).
static DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".cache",
    ".yarn",
    ".yarn/cache",
    ".pnpm-store",
    "node_modules",
    "dist",
    "build",
    "out",
    "target",
    "coverage",
    "tmp",
    "temp",
    ".turbo",
    ".next",
    ".nuxt",
    "Pods",
    ".venv",
    "venv",
    "env",
    ".mypy_cache",
    ".pytest_cache",
    ".DS_Store",
    "GitHub",
    ".github",
];

#[derive(ValueEnum, Clone, Copy, Debug)]
enum OutputFormat {
    Text,
    Json,
    Csv,
}

#[derive(Parser, Debug)]
#[command(name="shai-hulud-scan", version=VERSION, about="Static detector for the Sept 2025 npm supply-chain incident")]
struct Args {
    /// Target path to scan (folder containing many git repos is OK)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Max folder depth for *repo discovery* (git prune). Use --all to skip prune.
    #[arg(long, default_value_t = 5)]
    max_depth: usize,

    /// Scan all folders directly (do not prune to discovered .git repos)
    #[arg(long, action=ArgAction::SetTrue)]
    all: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t=OutputFormat::Text)]
    format: OutputFormat,

    /// Exit code 2 if any high/medium findings present
    #[arg(long, action=ArgAction::SetTrue)]
    fail_on_find: bool,

    /// Skip scanning package.json (lockfiles still scanned)
    #[arg(long, action=ArgAction::SetTrue)]
    no_package_json: bool,

    /// Enable extra checks (typosquat/homoglyph & net exfil heuristics)
    #[arg(long, action=ArgAction::SetTrue)]
    paranoid: bool,

    /// Number of worker threads (default: num_cpus)
    #[arg(long)]
    threads: Option<usize>,

    /// Path to compromised-packages.txt (lines: <name>:<version>)
    #[arg(long)]
    packages_file: Option<PathBuf>,

    /// Disable progress display
    #[arg(long, action=ArgAction::SetTrue)]
    no_progress: bool,

    /// Extra excludes (glob-ish; matched as substring on path)
    #[arg(long)]
    exclude: Vec<String>,

    /// Verbose logging
    #[arg(long, short='v', action=ArgAction::Count)]
    verbose: u8,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type")]
enum FindingKind {
    PackageVersion {
        package: String,
        version: String,
        source: String,
    },
    WorkflowFile,
    MaliciousHash {
        sha256: String,
    },
    SuspiciousContent {
        pattern: String,
    },
    PostInstallHook {
        command: String,
    },
    Trufflehog {
        detail: String,
    },
    GitBranch {
        branch: String,
        commit_head: Option<String>,
    },
    NamespaceWarning {
        namespace: String,
    },
    IntegrityIssue {
        detail: String,
    },
    Typosquat {
        detail: String,
    },
    NetExfil {
        detail: String,
    },
}

#[derive(Clone, Debug, Serialize)]
struct Finding {
    severity: Severity,
    repo_root: PathBuf,
    file: PathBuf,
    #[serde(flatten)]
    kind: FindingKind,
}

#[derive(Default, Serialize, Clone)]
struct Summary {
    matches: usize,
    repos_scanned: usize,
    duration_seconds: f64,
}

#[derive(Default, Serialize, Clone)]
struct Output {
    summary: Summary,
    findings: Vec<Finding>,
}

/// Embedded list — copied from your original prompt.
/// Accepts either table rows (`<name><whitespace><versions>`) *or* `name:version` lines.
const BAD_LIST_TEXT: &str = r#"
Package	Versions
@ahmedhfarag/ngx-perfect-scrollbar	20.0.20
@ahmedhfarag/ngx-virtual-scroller	4.0.4
@art-ws/common	2.0.28
@art-ws/config-eslint	2.0.4, 2.0.5
@art-ws/config-ts	2.0.7, 2.0.8
@art-ws/db-context	2.0.24
@art-ws/di	2.0.28, 2.0.32
@art-ws/di-node	2.0.13
@art-ws/eslint	1.0.5, 1.0.6
@art-ws/fastify-http-server	2.0.24, 2.0.27
@art-ws/http-server	2.0.21, 2.0.25
@art-ws/openapi	0.1.9, 0.1.12
@art-ws/package-base	1.0.5, 1.0.6
@art-ws/prettier	1.0.5, 1.0.6
@art-ws/slf	2.0.15, 2.0.22
@art-ws/ssl-info	1.0.9, 1.0.10
@art-ws/web-app	1.0.3, 1.0.4
@crowdstrike/commitlint	8.1.1, 8.1.2
@crowdstrike/falcon-shoelace	0.4.1, 0.4.2
@crowdstrike/foundry-js	0.19.1, 0.19.2
@crowdstrike/glide-core	0.34.2, 0.34.3
@crowdstrike/logscale-dashboard	1.205.1, 1.205.2
@crowdstrike/logscale-file-editor	1.205.1, 1.205.2
@crowdstrike/logscale-parser-edit	1.205.1, 1.205.2
@crowdstrike/logscale-search	1.205.1, 1.205.2
@crowdstrike/tailwind-toucan-base	5.0.1, 5.0.2
@ctrl/deluge	7.2.1, 7.2.2
@ctrl/golang-template	1.4.2, 1.4.3
@ctrl/magnet-link	4.0.3, 4.0.4
@ctrl/ngx-codemirror	7.0.1, 7.0.2
@ctrl/ngx-csv	6.0.1, 6.0.2
@ctrl/ngx-emoji-mart	9.2.1, 9.2.2
@ctrl/ngx-rightclick	4.0.1, 4.0.2
@ctrl/qbittorrent	9.7.1, 9.7.2
@ctrl/react-adsense	2.0.1, 2.0.2
@ctrl/shared-torrent	6.3.1, 6.3.2
@ctrl/tinycolor	4.1.1, 4.1.2
@ctrl/torrent-file	4.1.1, 4.1.2
@ctrl/transmission	7.3.1
@ctrl/ts-base32	4.0.1, 4.0.2
@hestjs/core	0.2.1
@hestjs/cqrs	0.1.6
@hestjs/demo	0.1.2
@hestjs/eslint-config	0.1.2
@hestjs/logger	0.1.6
@hestjs/scalar	0.1.7
@hestjs/validation	0.1.6
@nativescript-community/arraybuffers	1.1.6, 1.1.7, 1.1.8
@nativescript-community/gesturehandler	2.0.35
@nativescript-community/perms	3.0.5, 3.0.6, 3.0.7, 3.0.8, 3.0.9
@nativescript-community/sqlite	3.5.2, 3.5.3, 3.5.4, 3.5.5
@nativescript-community/text	1.6.9, 1.6.10, 1.6.11, 1.6.12, 1.6.13
@nativescript-community/typeorm	0.2.30, 0.2.31, 0.2.32, 0.2.33
@nativescript-community/ui-collectionview	6.0.6
@nativescript-community/ui-document-picker	1.1.27, 1.1.28
@nativescript-community/ui-drawer	0.1.30
@nativescript-community/ui-image	4.5.6
@nativescript-community/ui-label	1.3.35, 1.3.36, 1.3.37
@nativescript-community/ui-material-bottom-navigation	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-material-bottomsheet	7.2.72
@nativescript-community/ui-material-core	7.2.72, 7.2.73, 7.2.74, 7.2.75, 7.2.76
@nativescript-community/ui-material-core-tabs	7.2.72, 7.2.73, 7.2.74, 7.2.75, 7.2.76
@nativescript-community/ui-material-ripple	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-material-tabs	7.2.72, 7.2.73, 7.2.74, 7.2.75
@nativescript-community/ui-pager	14.1.36, 14.1.37, 14.1.38, 14.1.35
@nativescript-community/ui-pulltorefresh	2.5.4, 2.5.5, 2.5.6, 2.5.7
@nexe/config-manager	0.1.1
@nexe/eslint-config	0.1.1
@nexe/logger	0.1.3
@nstudio/angular	20.0.4, 20.0.5, 20.0.6
@nstudio/focus	20.0.4, 20.0.5, 20.0.6
@nstudio/nativescript-checkbox	2.0.6, 2.0.7, 2.0.8, 2.0.9
@nstudio/nativescript-loading-indicator	5.0.1, 5.0.2, 5.0.3, 5.0.4
@nstudio/ui-collectionview	5.1.11, 5.1.12, 5.1.13, 5.1.14
@nstudio/web	20.0.4
@nstudio/web-angular	20.0.4
@nstudio/xplat	20.0.5, 20.0.6, 20.0.7, 20.0.4
@nstudio/xplat-utils	20.0.5, 20.0.6, 20.0.7, 20.0.4
@operato/board	9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@operato/data-grist	9.0.29, 9.0.35, 9.0.36, 9.0.37
@operato/graphql	9.0.22, 9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@operato/headroom	9.0.2, 9.0.35, 9.0.36, 9.0.37
@operato/help	9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@operato/i18n	9.0.35, 9.0.36, 9.0.37
@operato/input	9.0.27, 9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@operato/layout	9.0.35, 9.0.36, 9.0.37
@operato/popup	9.0.22, 9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@operato/pull-to-refresh	9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42
@operato/shell	9.0.22, 9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39
@operato/styles	9.0.2, 9.0.35, 9.0.36, 9.0.37
@operato/utils	9.0.22, 9.0.35, 9.0.36, 9.0.37, 9.0.38, 9.0.39, 9.0.40, 9.0.41, 9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46
@teselagen/bounce-loader	0.3.16, 0.3.17
@teselagen/liquibase-tools	0.4.1
@teselagen/range-utils	0.3.14, 0.3.15
@teselagen/react-list	0.8.19, 0.8.20
@teselagen/react-table	6.10.19, 6.10.21
@thangved/callback-window	1.1.4
@things-factory/attachment-base	9.0.43, 9.0.44, 9.0.45, 9.0.46, 9.0.47, 9.0.48, 9.0.49, 9.0.50
@things-factory/auth-base	9.0.43, 9.0.44, 9.0.45
@things-factory/email-base	9.0.42, 9.0.43, 9.0.44, 9.0.45, 9.0.46, 9.0.47, 9.0.48, 9.0.49, 9.0.50, 9.0.51, 9.0.52, 9.0.53, 9.0.54
@things-factory/env	9.0.42, 9.0.43, 9.0.44, 9.0.45
@things-factory/integration-base	9.0.43, 9.0.44, 9.0.45
@things-factory/integration-marketplace	9.0.43, 9.0.44, 9.0.45
@things-factory/shell	9.0.43, 9.0.44, 9.0.45
@tnf-dev/api	1.0.8
@tnf-dev/core	1.0.8
@tnf-dev/js	1.0.8
@tnf-dev/mui	1.0.8
@tnf-dev/react	1.0.8
@ui-ux-gang/devextreme-angular-rpk	24.1.7
@yoobic/design-system	6.5.17
@yoobic/jpeg-camera-es6	1.0.13
@yoobic/yobi	8.7.53
airchief	0.3.1
airpilot	0.8.8
angulartics2	14.1.1, 14.1.2
browser-webdriver-downloader	3.0.8
capacitor-notificationhandler	0.0.2, 0.0.3
capacitor-plugin-healthapp	0.0.2, 0.0.3
capacitor-plugin-ihealth	1.1.8, 1.1.9
capacitor-plugin-vonage	1.0.2, 1.0.3
capacitorandroidpermissions	0.0.4, 0.0.5
config-cordova	0.8.5
cordova-plugin-voxeet2	1.0.24
cordova-voxeet	1.0.32
create-hest-app	0.1.9
db-evo	1.1.4, 1.1.5
devextreme-angular-rpk	21.2.8
ember-browser-services	5.0.2, 5.0.3
ember-headless-form	1.1.2, 1.1.3
ember-headless-form-yup	1.0.1
ember-headless-table	2.1.5, 2.1.6
ember-url-hash-polyfill	1.0.12, 1.0.13
ember-velcro	2.2.1, 2.2.2
encounter-playground	0.0.2, 0.0.3, 0.0.4, 0.0.5
eslint-config-crowdstrike	11.0.2, 11.0.3
eslint-config-crowdstrike-node	4.0.3, 4.0.4
eslint-config-teselagen	6.1.7
globalize-rpk	1.7.4
graphql-sequelize-teselagen	5.3.8
html-to-base64-image	1.0.2
json-rules-engine-simplified	0.2.1, 0.2.4, 0.2.3, 0.2.2
jumpgate	0.0.2
koa2-swagger-ui	5.11.1, 5.11.2
mcfly-semantic-release	1.3.1
mcp-knowledge-base	0.0.2
mcp-knowledge-graph	1.2.1
mobioffice-cli	1.0.3
monorepo-next	13.0.1, 13.0.2
mstate-angular	0.4.4
mstate-cli	0.4.7
mstate-dev-react	1.1.1
mstate-react	1.6.5
ng2-file-upload	7.0.2, 7.0.3, 8.0.1, 8.0.2, 8.0.3, 9.0.1
ngx-bootstrap	18.1.4, 19.0.3, 19.0.4, 20.0.3, 20.0.4, 20.0.5, 20.0.6
ngx-color	10.0.1, 10.0.2
ngx-toastr	19.0.1, 19.0.2
ngx-trend	8.0.1
ngx-ws	1.1.5, 1.1.6
oradm-to-gql	35.0.14, 35.0.15
oradm-to-sqlz	1.1.2, 1.1.3, 1.1.4
ove-auto-annotate	0.0.9
pm2-gelf-json	1.0.4, 1.0.5
printjs-rpk	1.6.1
react-complaint-image	0.0.32, 0.0.33, 0.0.34, 0.0.35
react-jsonschema-form-conditionals	0.3.18, 0.3.19, 0.3.20, 0.3.21
remark-preset-lint-crowdstrike	4.0.1, 4.0.2
rxnt-authentication	0.0.3, 0.0.4, 0.0.5, 0.0.6
rxnt-healthchecks-nestjs	1.0.2, 1.0.3, 1.0.4, 1.0.5
rxnt-kue	1.0.4, 1.0.5, 1.0.6, 1.0.7
swc-plugin-component-annotate	1.9.1, 1.9.2
tbssnch	1.0.2
teselagen-interval-tree	1.1.2
tg-client-query-builder	2.14.4, 2.14.5
tg-redbird	1.3.1
tg-seq-gen	1.0.9, 1.0.10
thangved-react-grid	1.0.3
ts-gaussian	3.0.5, 3.0.6
ts-imports	1.0.1, 1.0.2
tvi-cli	0.1.5
ve-bamreader	0.2.6
ve-editor	1.0.1
verror-extra	6.0.1
voip-callkit	1.0.2, 1.0.3
wdio-web-reporter	0.1.3
yargs-help-output	5.0.3
yoo-styles	6.0.326
"#;

/// Load `name:version` pairs from a file; ignore comments/blank; also accepts the table format.
fn load_compromised_file(path: &Path) -> Result<HashMap<String, HashSet<String>>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    let content = fs::read_to_string(path)?;
    parse_into_map(&content, &mut map);
    Ok(map)
}

/// Merge both the embedded list and optional file into a single map
fn load_compromised_sets(extra_file: Option<PathBuf>) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    parse_into_map(BAD_LIST_TEXT, &mut map);

    // Additional sources: CLI file > ./compromised-packages.txt > CARGO_MANIFEST_DIR
    let candidates: Vec<PathBuf> = extra_file
        .into_iter()
        .chain({
            let mut v = Vec::new();
            v.push(PathBuf::from("compromised-packages.txt"));
            if let Ok(root) = std::env::var("CARGO_MANIFEST_DIR") {
                v.push(Path::new(&root).join("compromised-packages.txt"));
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    v.push(dir.join("compromised-packages.txt"));
                }
            }
            v.into_iter()
        })
        .collect();

    for p in candidates {
        if p.exists() {
            if let Ok(m) = load_compromised_file(&p) {
                merge_map(&mut map, m);
            }
        }
    }
    map
}

fn merge_map(into: &mut HashMap<String, HashSet<String>>, m: HashMap<String, HashSet<String>>) {
    for (k, vs) in m {
        into.entry(k).or_default().extend(vs);
    }
}

/// Parses both table (`name <tab> versions`) and `name:version` lines.
fn parse_into_map(text: &str, out: &mut HashMap<String, HashSet<String>>) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("Package") {
            continue;
        }
        if let Some((name, ver)) = line.split_once(':') {
            let name = name.trim().to_string();
            let ver = ver.trim().to_string();
            if !name.is_empty() && !ver.is_empty() {
                out.entry(name).or_default().insert(ver);
            }
            continue;
        }
        // Table-ish: "<name> \t <versions...>"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let name = parts[0].trim();
        if name.is_empty() {
            continue;
        }
        let rest = line
            .strip_prefix(name)
            .unwrap_or("")
            .trim_matches(|c: char| c.is_whitespace());
        if rest.is_empty() {
            continue;
        }
        for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            out.entry(name.to_string())
                .or_default()
                .insert(v.to_string());
        }
    }
}

/// Quick “is dir path excluded?” check (component-based).
fn is_excluded(path: &Path, extra_excludes: &[String]) -> bool {
    for comp in path.components() {
        if let std::path::Component::Normal(s) = comp {
            if DEFAULT_EXCLUDES.iter().any(|d| s == OsStr::new(d)) {
                return true;
            }
            if extra_excludes
                .iter()
                .any(|sub| s.to_string_lossy().contains(sub))
            {
                return true;
            }
        }
    }
    false
}

fn is_git_repo(dir: &Path) -> bool {
    dir.join(".git").exists()
}

fn discover_git_repos(root: &Path, max_depth: usize, extra_excludes: &[String]) -> Vec<PathBuf> {
    let mut repos = Vec::new();
    // Use WalkDir (fast shallow), stop at depth, skip excluded components.
    for entry in WalkDir::new(root)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir())
    {
        let p = entry.path();
        if is_excluded(p, extra_excludes) {
            continue;
        }
        if is_git_repo(p) {
            repos.push(p.to_path_buf());
        }
    }
    repos
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// read text (with size guard)
fn read_small_text(path: &Path, max_bytes: usize) -> Result<String> {
    let md = fs::metadata(path)?;
    if md.len() as usize > max_bytes {
        bail!("too large");
    }
    let mut s = String::new();
    fs::File::open(path)?.read_to_string(&mut s)?;
    Ok(s)
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(n) = args.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .ok();
    }

    let compromised = Arc::new(load_compromised_sets(args.packages_file.clone()));
    let progress = if args.no_progress {
        None
    } else {
        Some(MultiProgress::new())
    };

    let start = std::time::Instant::now();

    let repos: Vec<PathBuf> = if args.all {
        vec![args.path.canonicalize()?]
    } else {
        let r = discover_git_repos(&args.path, args.max_depth, &args.exclude);
        if r.is_empty() {
            vec![args.path.canonicalize()?]
        } else {
            r
        }
    };

    let total = repos.len();
    let bar_overall = progress.as_ref().map(|mp| {
        let pb = mp.add(ProgressBar::new(total as u64));
        pb.set_style(
            ProgressStyle::with_template("{prefix} {wide_bar} {pos}/{len} repos  {msg}").unwrap(),
        );
        pb.set_prefix(format!("{}", Emoji("🧭", "")));
        pb.enable_steady_tick(Duration::from_millis(100));
        pb
    });

    let findings_all = Arc::new(Mutex::new(Vec::<Finding>::new()));

    repos.par_iter().for_each(|repo_root| {
        let repo_progress = bar_overall.as_ref().map(|pb| pb.clone());
        let repo_findings = scan_repo(repo_root, &args, &compromised, repo_progress.clone());
        if let Ok(mut lock) = findings_all.lock() {
            lock.extend(repo_findings);
        }
        if let Some(pb) = &bar_overall {
            pb.inc(1);
        }
    });

    if let Some(pb) = &bar_overall {
        pb.finish_and_clear();
    }

    let duration = start.elapsed().as_secs_f64();
    let findings = Arc::try_unwrap(findings_all).unwrap().into_inner().unwrap();

    let summary = Summary {
        matches: findings.len(),
        repos_scanned: total,
        duration_seconds: duration,
    };

    match args.format {
        OutputFormat::Json => {
            let out = Output {
                summary: summary.clone(),
                findings: findings.clone(),
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        OutputFormat::Csv => {
            println!("severity,repo_root,file,type,detail,package,version,source");
            for f in &findings {
                let (typ, detail, pkg, ver, src) = match &f.kind {
                    FindingKind::PackageVersion {
                        package,
                        version,
                        source,
                    } => (
                        "package".to_string(),
                        String::new(),
                        package.clone(),
                        version.clone(),
                        source.clone(),
                    ),
                    FindingKind::WorkflowFile => (
                        "workflow".to_string(),
                        "shai-hulud-workflow.yml".to_string(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::MaliciousHash { sha256 } => (
                        "hash".to_string(),
                        sha256.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::SuspiciousContent { pattern } => (
                        "content".to_string(),
                        pattern.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::PostInstallHook { command } => (
                        "postinstall".to_string(),
                        command.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::Trufflehog { detail } => (
                        "trufflehog".to_string(),
                        detail.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::GitBranch {
                        branch,
                        commit_head,
                    } => (
                        "git-branch".to_string(),
                        match commit_head {
                            Some(head) if !head.is_empty() => format!("{} ({})", branch, head),
                            _ => branch.clone(),
                        },
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::NamespaceWarning { namespace } => (
                        "namespace".to_string(),
                        namespace.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::IntegrityIssue { detail } => (
                        "integrity".to_string(),
                        detail.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::Typosquat { detail } => (
                        "typosquat".to_string(),
                        detail.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                    FindingKind::NetExfil { detail } => (
                        "net-exfil".to_string(),
                        detail.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                    ),
                };
                println!(
                    "{:?},{},{},{},{},{},{},{}",
                    f.severity,
                    f.repo_root.display(),
                    f.file.display(),
                    typ,
                    detail,
                    pkg,
                    ver,
                    src,
                );
            }
        }
        OutputFormat::Text => {
            println!(
                "{} Repos scanned: {}   Time: {:.2}s",
                style("✓ Scan complete").green().bold(),
                total,
                duration
            );
            if findings.is_empty() {
                println!("{}", style("No indicators found.").green());
            } else {
                let mut by_repo: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
                for f in &findings {
                    by_repo
                        .entry(f.repo_root.display().to_string())
                        .or_default()
                        .push(f);
                }
                for (repo, fs) in by_repo {
                    println!("\n{} {}", style("Repo:").cyan().bold(), repo);
                    for f in fs {
                        match &f.kind {
                            FindingKind::PackageVersion {
                                package,
                                version,
                                source,
                            } => {
                                println!(
                                    "  - {} {}@{} {}  → {}",
                                    style("HIGH").red().bold(),
                                    package,
                                    version,
                                    style(format!("[{}]", source)).dim(),
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::WorkflowFile => {
                                println!(
                                    "  - {} shai-hulud-workflow.yml → {}",
                                    style("HIGH").red().bold(),
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::MaliciousHash { sha256 } => {
                                println!(
                                    "  - {} file hash={} → {}",
                                    style("HIGH").red().bold(),
                                    sha256,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::PostInstallHook { command } => {
                                println!(
                                    "  - {} suspicious postinstall: '{}' → {}",
                                    style("HIGH").red().bold(),
                                    command,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::SuspiciousContent { pattern } => {
                                println!(
                                    "  - {} suspicious content: {} → {}",
                                    style("MED").yellow().bold(),
                                    pattern,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::Trufflehog { detail } => {
                                println!(
                                    "  - {} trufflehog: {} → {}",
                                    style("MED").yellow().bold(),
                                    detail,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::GitBranch {
                                branch,
                                commit_head,
                            } => {
                                println!(
                                    "  - {} git branch '{}' ({})",
                                    style("MED").yellow().bold(),
                                    branch,
                                    commit_head.clone().unwrap_or_default()
                                );
                            }
                            FindingKind::NamespaceWarning { namespace } => {
                                println!(
                                    "  - {} packages from namespace {} → {}",
                                    style("MED").yellow().bold(),
                                    namespace,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::IntegrityIssue { detail } => {
                                println!(
                                    "  - {} integrity: {} → {}",
                                    style("MED").yellow().bold(),
                                    detail,
                                    rel(&f.repo_root, &f.file)
                                );
                            }
                            FindingKind::Typosquat { detail } => {
                                println!("  - {} {}", style("MED").yellow().bold(), detail);
                            }
                            FindingKind::NetExfil { detail } => {
                                println!("  - {} {}", style("MED").yellow().bold(), detail);
                            }
                        }
                    }
                }
                println!("\n{} {}", style("Total findings:").bold(), findings.len());
            }
        }
    }

    if !findings.is_empty() && args.fail_on_find {
        std::process::exit(2);
    }
    Ok(())
}

fn rel(root: &Path, f: &Path) -> String {
    diff_paths(f, root)
        .unwrap_or_else(|| f.to_path_buf())
        .display()
        .to_string()
}

// ---- Core repo scan ---------------------------------------------------------

fn scan_repo(
    repo_root: &Path,
    args: &Args,
    compromised: &Arc<HashMap<String, HashSet<String>>>,
    progress: Option<ProgressBar>,
) -> Vec<Finding> {
    let findings_arc: Arc<Mutex<Vec<Finding>>> = Arc::new(Mutex::new(Vec::new()));
    let compromised = compromised.clone();

    let suspicious_re =
        Arc::new(Regex::new(r"(?i)(webhook\.site|bb8ca5f6-4175-45d2-b042-fc9ebb8170b7)").unwrap());
    let trufflehog_re = Arc::new(Regex::new(r"(?i)trufflehog").unwrap());
    let credential_re = Arc::new(Regex::new(
        r"(?i)(AWS_ACCESS_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|SLACK_WEBHOOK|process\.env)"
    ).unwrap());
    let net_exfil_re = Arc::new(Regex::new(
        r#"(?i)(curl\s+https?://|wget\s+https?://|invoke-webrequest\s+https?://|invoke-restmethod\s+https?://|bitsadmin\b|certutil\s+-urlcache|fetch\(['"]https?://)"#
    ).unwrap());

    let repo_label = Arc::new(repo_root.display().to_string());
    if let Some(pb) = &progress {
        pb.set_message(format!("Scanning {}", repo_label.as_ref()));
    }

    let counter = Arc::new(AtomicUsize::new(0));

    let no_package_json = args.no_package_json;
    let paranoid = args.paranoid;
    let verbose = args.verbose;
    let excludes = args.exclude.clone();

    let mut builder = WalkBuilder::new(repo_root);
    builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(false)
        .git_exclude(false)
        .git_global(false);

    let counter_for_walk = counter.clone();
    let progress_for_walk = progress.clone();
    let repo_label_for_walk = repo_label.clone();
    let findings_for_walk = findings_arc.clone();

    builder.build_parallel().run(move || {
        let compromised = compromised.clone();
        let findings = findings_for_walk.clone();
        let excludes = excludes.clone();
        let repo_root = repo_root.to_path_buf();
        let suspicious_re = suspicious_re.clone();
        let trufflehog_re = trufflehog_re.clone();
        let credential_re = credential_re.clone();
        let net_exfil_re = net_exfil_re.clone();
        let counter = counter_for_walk.clone();
        let progress = progress_for_walk.clone();
        let repo_label = repo_label_for_walk.clone();

        Box::new(move |entry_res| {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => return WalkState::Continue,
            };
            let path = entry.path();
            if is_excluded(path, &excludes) {
                return WalkState::Skip;
            }
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                return WalkState::Continue;
            }

            let name = entry.file_name().to_string_lossy();
            let mut skip_general = false;

            let processed = counter.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(pb) = progress.as_ref() {
                if processed % 250 == 0 {
                    pb.set_message(format!("{} files in {}", processed, repo_label.as_ref()));
                }
            }

            if name.ends_with(".js") || name.ends_with(".ts") || name.ends_with(".json") {
                if fs::metadata(path)
                    .map(|m| m.len() <= 5_000_000)
                    .unwrap_or(true)
                {
                    if let Ok(hash) = sha256_file(path) {
                        if hash == MALICIOUS_HASH {
                            push_find(
                                &findings,
                                &repo_root,
                                path,
                                Severity::High,
                                FindingKind::MaliciousHash { sha256: hash },
                            );
                        }
                    }
                }
            }

            if name == "shai-hulud-workflow.yml" {
                push_find(
                    &findings,
                    &repo_root,
                    path,
                    Severity::High,
                    FindingKind::WorkflowFile,
                );
            }

            match name.as_ref() {
                "package-lock.json" | "npm-shrinkwrap.json" => {
                    let mut namespace_hits = BTreeSet::new();
                    if let Ok(pairs) = extract_from_package_lock(path) {
                        for (pkg, ver) in pairs {
                            if check_bad(&compromised, &pkg, &ver) {
                                push_find(
                                    &findings,
                                    &repo_root,
                                    path,
                                    Severity::High,
                                    FindingKind::PackageVersion {
                                        package: pkg.clone(),
                                        version: ver.clone(),
                                        source: "npm-lock".into(),
                                    },
                                );
                            }
                            if let Some(ns) = compromised_namespace(&pkg) {
                                namespace_hits.insert(ns.to_string());
                            }
                        }
                    }
                    for ns in namespace_hits {
                        push_find(
                            &findings,
                            &repo_root,
                            path,
                            Severity::Medium,
                            FindingKind::NamespaceWarning { namespace: ns },
                        );
                    }
                    lockfile_integrity_checks(&findings, &repo_root, path);
                }
                "yarn.lock" => {
                    let mut namespace_hits = BTreeSet::new();
                    if let Ok(pairs) = extract_from_yarn_lock(path) {
                        for (pkg, ver) in pairs {
                            if check_bad(&compromised, &pkg, &ver) {
                                push_find(
                                    &findings,
                                    &repo_root,
                                    path,
                                    Severity::High,
                                    FindingKind::PackageVersion {
                                        package: pkg.clone(),
                                        version: ver.clone(),
                                        source: "yarn-lock".into(),
                                    },
                                );
                            }
                            if let Some(ns) = compromised_namespace(&pkg) {
                                namespace_hits.insert(ns.to_string());
                            }
                        }
                    }
                    for ns in namespace_hits {
                        push_find(
                            &findings,
                            &repo_root,
                            path,
                            Severity::Medium,
                            FindingKind::NamespaceWarning { namespace: ns },
                        );
                    }
                    lockfile_integrity_checks(&findings, &repo_root, path);
                }
                "pnpm-lock.yaml" | "pnpm-lock.yml" => {
                    let mut namespace_hits = BTreeSet::new();
                    if let Ok(pairs) = extract_from_pnpm_lock(path) {
                        for (pkg, ver) in pairs {
                            if check_bad(&compromised, &pkg, &ver) {
                                push_find(
                                    &findings,
                                    &repo_root,
                                    path,
                                    Severity::High,
                                    FindingKind::PackageVersion {
                                        package: pkg.clone(),
                                        version: ver.clone(),
                                        source: "pnpm-lock".into(),
                                    },
                                );
                            }
                            if let Some(ns) = compromised_namespace(&pkg) {
                                namespace_hits.insert(ns.to_string());
                            }
                        }
                    }
                    for ns in namespace_hits {
                        push_find(
                            &findings,
                            &repo_root,
                            path,
                            Severity::Medium,
                            FindingKind::NamespaceWarning { namespace: ns },
                        );
                    }
                    lockfile_integrity_checks(&findings, &repo_root, path);
                }
                "package.json" if !no_package_json => {
                    if let Err(err) = scan_package_json(
                        &repo_root,
                        path,
                        &compromised,
                        &findings,
                        paranoid,
                        net_exfil_re.as_ref(),
                        credential_re.as_ref(),
                    ) {
                        if verbose > 0 {
                            eprintln!("[warn] failed to parse {}: {}", path.display(), err);
                        }
                    }
                    skip_general = true;
                }
                _ => {}
            }

            if !skip_general && should_scan_text(path) {
                if let Ok(content) = read_small_text(path, 512 * 1024) {
                    check_suspicious_content(&findings, &repo_root, path, &content, &suspicious_re);
                    check_trufflehog_content(
                        &findings,
                        &repo_root,
                        path,
                        &content,
                        &trufflehog_re,
                        &credential_re,
                    );
                    if paranoid {
                        check_net_exfil(
                            &findings,
                            &repo_root,
                            path,
                            &content,
                            &net_exfil_re,
                            &credential_re,
                        );
                    }
                }
            }

            WalkState::Continue
        })
    });

    check_git_branches(repo_root, &findings_arc);

    if let Some(pb) = &progress {
        let total = counter.load(Ordering::Relaxed);
        pb.set_message(format!("✓ {} ({} files)", repo_label.as_ref(), total));
    }

    match Arc::try_unwrap(findings_arc) {
        Ok(m) => m.into_inner().unwrap_or_default(),
        Err(arc) => arc.lock().map(|g| g.clone()).unwrap_or_default(),
    }
}

fn compromised_namespace(package: &str) -> Option<&'static str> {
    COMPROMISED_NAMESPACES
        .iter()
        .copied()
        .find(|ns| package.starts_with(ns))
}

fn push_find(
    findings: &Arc<Mutex<Vec<Finding>>>,
    repo_root: &Path,
    file: &Path,
    severity: Severity,
    kind: FindingKind,
) {
    if let Ok(mut guard) = findings.lock() {
        guard.push(Finding {
            severity,
            repo_root: repo_root.to_path_buf(),
            file: file.to_path_buf(),
            kind,
        });
    }
}

fn check_bad(map: &HashMap<String, HashSet<String>>, package: &str, version: &str) -> bool {
    map.get(package)
        .map_or(false, |set| set.contains(version) || set.contains("*"))
}

fn extract_from_package_lock(path: &Path) -> Result<Vec<(String, String)>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let json: Json =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let mut set: BTreeSet<(String, String)> = BTreeSet::new();

    if let Some(packages) = json.get("packages").and_then(|v| v.as_object()) {
        for (name, info) in packages {
            if name.is_empty() {
                continue;
            }
            if let Some(ver) = info.get("version").and_then(|v| v.as_str()) {
                let pkg = name.trim_start_matches("node_modules/").to_string();
                if !pkg.is_empty() {
                    set.insert((pkg, ver.to_string()));
                }
            }
        }
    }

    if let Some(deps) = json.get("dependencies").and_then(|v| v.as_object()) {
        collect_from_dep_map(deps, &mut set);
    }

    Ok(set.into_iter().collect())
}

fn collect_from_dep_map(map: &serde_json::Map<String, Json>, out: &mut BTreeSet<(String, String)>) {
    for (name, value) in map {
        if let Some(ver) = value.get("version").and_then(|v| v.as_str()) {
            out.insert((name.clone(), ver.to_string()));
        } else if let Some(ver) = value.as_str() {
            out.insert((name.clone(), ver.to_string()));
        }
        if let Some(transitive) = value.get("dependencies").and_then(|v| v.as_object()) {
            collect_from_dep_map(transitive, out);
        }
    }
}

fn extract_from_yarn_lock(path: &Path) -> Result<Vec<(String, String)>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut current: Vec<String> = Vec::new();

    for line in text.lines() {
        if line.starts_with('\"')
            || line.starts_with('\'')
            || (!line.starts_with(' ') && line.ends_with(':'))
        {
            current.clear();
            let header = line.trim_end_matches(':');
            for piece in header.split(',') {
                let piece = piece.trim().trim_matches(['\"', '\'']);
                if piece.is_empty() {
                    continue;
                }
                if let Some((pkg, _)) = piece.rsplit_once('@') {
                    current.push(pkg.to_string());
                }
            }
        } else if line.trim_start().starts_with("version ") {
            let trimmed = line.trim();
            if let Some(start) = trimmed.find('"') {
                let rest = &trimmed[start + 1..];
                if let Some(end) = rest.find('"') {
                    let version = &rest[..end];
                    for pkg in &current {
                        set.insert((pkg.clone(), version.to_string()));
                    }
                    current.clear();
                }
            }
        }
    }

    Ok(set.into_iter().collect())
}

fn extract_from_pnpm_lock(path: &Path) -> Result<Vec<(String, String)>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let mut set: BTreeSet<(String, String)> = BTreeSet::new();

    if let Some(packages) = yaml.get("packages").and_then(|v| v.as_mapping()) {
        for (k, v) in packages {
            if let Some(key) = k.as_str() {
                if let Some((name, ver)) = parse_pnpm_key(key) {
                    set.insert((name, ver));
                }
            }
            if let Some(version) = v.get("version").and_then(|v| v.as_str()) {
                if let Some(key) = k.as_str() {
                    if let Some((name, _)) = parse_pnpm_key(key) {
                        set.insert((name, version.to_string()));
                    }
                }
            }
        }
    }

    Ok(set.into_iter().collect())
}

fn parse_pnpm_key(key: &str) -> Option<(String, String)> {
    let trimmed = key.trim_start_matches('/').trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(idx) = trimmed.rfind('/') {
        let (name, ver) = trimmed.split_at(idx);
        let version = ver.trim_start_matches('/').trim();
        let name = name.trim();
        if !name.is_empty() && !version.is_empty() {
            return Some((name.to_string(), version.to_string()));
        }
    }
    if let Some(idx) = trimmed.rfind('@') {
        if idx > 0 {
            let (name, ver) = trimmed.split_at(idx);
            let version = ver.trim_start_matches('@').trim();
            let name = name.trim();
            if !name.is_empty() && !version.is_empty() {
                return Some((name.to_string(), version.to_string()));
            }
        }
    }
    None
}

fn lockfile_integrity_checks(findings: &Arc<Mutex<Vec<Finding>>>, repo_root: &Path, path: &Path) {
    const WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);
    let mut recent = false;
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = SystemTime::now().duration_since(modified) {
                if age <= WINDOW {
                    recent = true;
                }
            }
        }
    }

    if !recent {
        return;
    }

    if let Ok(content) = read_small_text(path, 3 * 1024 * 1024) {
        if content.contains("@ctrl") {
            push_find(
                findings,
                repo_root,
                path,
                Severity::Medium,
                FindingKind::IntegrityIssue {
                    detail: "Lockfile recently modified and references @ctrl packages".into(),
                },
            );
        }
    }
}

fn scan_package_json(
    repo_root: &Path,
    path: &Path,
    compromised: &HashMap<String, HashSet<String>>,
    findings: &Arc<Mutex<Vec<Finding>>>,
    paranoid: bool,
    net_exfil_re: &Regex,
    credential_re: &Regex,
) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let json: Json =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;

    let mut namespace_hits = BTreeSet::new();
    let mut typosquat_hits = BTreeSet::new();

    for (pkg, ver_spec) in collect_dependencies(&json) {
        let normalized = normalize_version(&ver_spec);
        if check_bad(compromised, &pkg, normalized.as_ref())
            || check_bad(compromised, &pkg, &ver_spec)
        {
            push_find(
                findings,
                repo_root,
                path,
                Severity::High,
                FindingKind::PackageVersion {
                    package: pkg.clone(),
                    version: normalized.into_owned(),
                    source: "package.json".into(),
                },
            );
        }

        if let Some(ns) = compromised_namespace(&pkg) {
            namespace_hits.insert(ns.to_string());
        }

        if paranoid {
            if let Some(detail) = typosquat_detail(&pkg) {
                typosquat_hits.insert(detail);
            }
        }
    }

    for ns in namespace_hits {
        push_find(
            findings,
            repo_root,
            path,
            Severity::Medium,
            FindingKind::NamespaceWarning { namespace: ns },
        );
    }

    if paranoid {
        for detail in typosquat_hits {
            push_find(
                findings,
                repo_root,
                path,
                Severity::Medium,
                FindingKind::Typosquat { detail },
            );
        }
    }

    if let Some(obj) = json.as_object() {
        if let Some(scripts) = obj.get("scripts").and_then(|v| v.as_object()) {
            if let Some(postinstall) = scripts.get("postinstall").and_then(|v| v.as_str()) {
                if is_suspicious_postinstall(postinstall) {
                    push_find(
                        findings,
                        repo_root,
                        path,
                        Severity::High,
                        FindingKind::PostInstallHook {
                            command: postinstall.to_string(),
                        },
                    );
                }
                if paranoid && net_exfil_re.is_match(postinstall) {
                    let severity = if credential_re.is_match(postinstall) {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    push_find(
                        findings,
                        repo_root,
                        path,
                        severity,
                        FindingKind::NetExfil {
                            detail: format!("Suspicious postinstall script: {}", postinstall),
                        },
                    );
                }
            }

            if paranoid {
                for (name, value) in scripts {
                    if let Some(cmd) = value.as_str() {
                        if net_exfil_re.is_match(cmd) {
                            let severity = if credential_re.is_match(cmd) {
                                Severity::High
                            } else {
                                Severity::Medium
                            };
                            push_find(
                                findings,
                                repo_root,
                                path,
                                severity,
                                FindingKind::NetExfil {
                                    detail: format!("Suspicious script '{}': {}", name, cmd),
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn collect_dependencies(json: &Json) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(obj) = json.as_object() {
        for key in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            if let Some(section) = obj.get(key) {
                collect_dependencies_from_section(section, &mut out);
            }
        }
    }
    out
}

fn collect_dependencies_from_section(section: &Json, out: &mut Vec<(String, String)>) {
    if let Some(map) = section.as_object() {
        for (name, value) in map {
            if let Some(v) = value.as_str() {
                out.push((name.clone(), v.to_string()));
            } else if let Some(obj) = value.as_object() {
                if let Some(v) = obj.get("version").and_then(|v| v.as_str()) {
                    out.push((name.clone(), v.to_string()));
                }
            }
        }
    }
}

fn normalize_version(spec: &str) -> Cow<'_, str> {
    let trimmed = spec.trim();
    let trimmed = trimmed.strip_prefix("workspace:").unwrap_or(trimmed);
    let stripped = trimmed.trim_start_matches(|c| matches!(c, '^' | '~' | '=' | '<' | '>'));
    if stripped == trimmed {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(stripped.to_string())
    }
}

fn is_suspicious_postinstall(cmd: &str) -> bool {
    let lowered = cmd.to_ascii_lowercase();
    let keywords = [
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "powershell",
        "bash",
        "sh",
        "node -e",
        "python",
        "perl",
        "certutil",
        "nc ",
    ];
    lowered.contains("http://")
        || lowered.contains("https://")
        || keywords.iter().any(|k| lowered.contains(k))
}

fn should_scan_text(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx" | "json" | "yml" | "yaml" | "sh"
            | "ps1" | "psm1" | "py" | "rb" | "lock" => true,
            _ => false,
        }
    } else {
        false
    }
}

fn check_suspicious_content(
    findings: &Arc<Mutex<Vec<Finding>>>,
    repo_root: &Path,
    path: &Path,
    content: &str,
    pattern: &Regex,
) {
    let mut hits = BTreeSet::new();
    for mat in pattern.find_iter(content) {
        hits.insert(mat.as_str().to_string());
    }
    for pat in hits {
        push_find(
            findings,
            repo_root,
            path,
            Severity::Medium,
            FindingKind::SuspiciousContent { pattern: pat },
        );
    }
}

fn check_trufflehog_content(
    findings: &Arc<Mutex<Vec<Finding>>>,
    repo_root: &Path,
    path: &Path,
    content: &str,
    trufflehog_re: &Regex,
    credential_re: &Regex,
) {
    if trufflehog_re.is_match(content) {
        let severity = if credential_re.is_match(content) {
            Severity::High
        } else {
            Severity::Medium
        };
        let detail = if severity == Severity::High {
            "Trufflehog references with credential keywords present"
        } else {
            "Trufflehog references detected"
        };
        push_find(
            findings,
            repo_root,
            path,
            severity,
            FindingKind::Trufflehog {
                detail: detail.into(),
            },
        );
    }
}

fn check_net_exfil(
    findings: &Arc<Mutex<Vec<Finding>>>,
    repo_root: &Path,
    path: &Path,
    content: &str,
    net_exfil_re: &Regex,
    credential_re: &Regex,
) {
    if net_exfil_re.is_match(content) {
        let severity = if credential_re.is_match(content) {
            Severity::High
        } else {
            Severity::Medium
        };
        let snippet = content
            .lines()
            .find(|line| net_exfil_re.is_match(line))
            .map(|line| line.trim().to_string())
            .unwrap_or_else(|| "Potential exfiltration pattern".into());
        push_find(
            findings,
            repo_root,
            path,
            severity,
            FindingKind::NetExfil { detail: snippet },
        );
    }
}

fn check_git_branches(repo_root: &Path, findings: &Arc<Mutex<Vec<Finding>>>) {
    let refs = repo_root.join(".git/refs/heads");
    if !refs.exists() {
        return;
    }

    for entry in WalkDir::new(&refs).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                let branch_name = entry
                    .path()
                    .strip_prefix(&refs)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| entry.file_name().to_string_lossy().to_string());
                if branch_name.contains("shai-hulud") {
                    let commit = fs::read_to_string(entry.path())
                        .ok()
                        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()));
                    let short = commit
                        .as_ref()
                        .map(|s| s.chars().take(12).collect::<String>());
                    push_find(
                        findings,
                        repo_root,
                        rel,
                        Severity::Medium,
                        FindingKind::GitBranch {
                            branch: branch_name,
                            commit_head: short,
                        },
                    );
                }
            }
        }
    }
}

fn typosquat_detail(package: &str) -> Option<String> {
    if package.chars().any(|c| !c.is_ascii()) {
        return Some(format!(
            "Package '{}' contains non-ASCII characters",
            package
        ));
    }

    let base = package.split('/').last().unwrap_or(package);
    for candidate in POPULAR_PACKAGES {
        let distance = levenshtein_distance(base, candidate);
        if distance > 0 && distance <= 1 {
            return Some(format!(
                "Package '{}' is one edit away from '{}'",
                package, candidate
            ));
        }
    }
    None
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();

    for (i, &ac) in a_chars.iter().enumerate() {
        let mut current = vec![i + 1];
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = if ac == bc { 0 } else { 1 };
            let insert = current[j] + 1;
            let delete = prev[j + 1] + 1;
            let substitute = prev[j] + cost;
            current.push(insert.min(delete).min(substitute));
        }
        prev = current;
    }

    prev[b_chars.len()]
}

const POPULAR_PACKAGES: &[&str] = &[
    "react",
    "vue",
    "angular",
    "express",
    "lodash",
    "axios",
    "typescript",
    "webpack",
    "babel",
    "eslint",
    "jest",
    "mocha",
    "chalk",
    "debug",
    "commander",
    "inquirer",
    "yargs",
    "request",
    "moment",
    "underscore",
    "jquery",
    "bootstrap",
    "socket.io",
    "redis",
    "mongoose",
    "passport",
];
