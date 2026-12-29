//! Workspace inputs and lookup paths without fetching.
//!
//! Named inputs come from the flake lock, tack pins or the lookup path,
//! in that order. Tack pins remain available alongside a flake lock.
//! When enabled, Nix supplies the effective lookup path and fixed pin paths.

pub mod flake;
pub mod nix_path;
pub mod registry;
pub mod tack;

use std::{
  collections::{BTreeMap, BTreeSet},
  ffi::OsString,
  fmt::Write as _,
  path::{Path, PathBuf},
};

pub use nib_analysis::LookupEntry;
use nib_analysis::{Inputs, TackProject, resolve::normalise};
use nib_config::EvalSection;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
  Cache,
  Cancel,
  EvalError,
  Limits,
  NixCli,
  Run,
  error_chain,
  eval::json_literal,
  key::{Environment, fnv1a},
  store,
};

/// What declares an input or lookup path entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputOrigin {
  /// The workspace's `flake.lock`.
  Flake,
  /// The workspace's tack pins.
  Tack,
  /// The lookup path.
  LookupPath,
}

impl InputOrigin {
  /// The lock that pins inputs of this origin, if there is one.
  #[must_use]
  pub const fn lock(self) -> Option<LockOrigin> {
    match self {
      Self::Flake => Some(LockOrigin::Flake),
      Self::Tack => Some(LockOrigin::Tack),
      Self::LookupPath => None,
    }
  }
}

impl std::fmt::Display for InputOrigin {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Flake => LockOrigin::Flake.fmt(formatter),
      Self::Tack => LockOrigin::Tack.fmt(formatter),
      Self::LookupPath => formatter.write_str("lookup path entry"),
    }
  }
}

/// The lock [`fetch_input`] reads an input from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockOrigin {
  /// The workspace's `flake.lock`.
  Flake,
  /// The workspace's tack pins.
  Tack,
}

impl std::fmt::Display for LockOrigin {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str(match self {
      Self::Flake => "flake input",
      Self::Tack => "tack pin",
    })
  }
}

/// Why an input or lookup path entry has no path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reason {
  /// A locked tree that [`fetch_input`] can fetch is missing from the store.
  NotFetched {
    /// The store path it would have.
    store_path: PathBuf,
  },
  /// The patched tree of a tack pin is missing from the store. Only tack
  /// can recreate it.
  NotMaterialized,
  /// The output of a tack pin that Nix builds is missing from the store.
  NotBuilt,
  /// A local path that does not exist.
  Missing { path: PathBuf },
  /// The input is a single file, not a source tree.
  File,
  /// The lock entry has nothing that fixes its contents.
  Unlocked,
  /// A tack pin has no entry in `pins.lock.json`.
  NoLockEntry,
  /// A remote entry or flake reference could not be resolved offline.
  Remote { entry: String },
  /// A relative lookup path entry, which Nix reads against its working
  /// directory.
  Relative { entry: String },
  /// The path is a derivation output that only Nix can compute, and Nix was
  /// not asked or failed.
  NeedsNix,
  /// A top-level tack pin follows a nested input that discovery cannot resolve.
  Nested {
    /// What it follows: the pin, then the inputs below it, joined by `/`.
    target: String,
  },
  /// The lock file is inconsistent.
  Invalid { message: String },
}

impl std::fmt::Display for Reason {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::NotFetched { .. } => formatter.write_str("not in the store"),
      Self::NotMaterialized => {
        formatter.write_str("patched tree not in the store; run `tack materialize`")
      },
      Self::NotBuilt => formatter.write_str("not built yet; Nix builds it on first use"),
      Self::Missing { path } => {
        write!(formatter, "{} does not exist", path.display())
      },
      Self::File => formatter.write_str("a file, not a directory"),
      Self::Unlocked => formatter.write_str("not locked"),
      Self::NoLockEntry => formatter.write_str("not in the lock file"),
      Self::Remote { .. } => formatter.write_str("remote, never fetched"),
      Self::Relative { .. } => formatter.write_str("a relative path"),
      Self::NeedsNix => formatter.write_str("its path needs Nix"),
      Self::Nested { target } => {
        write!(formatter, "follows `{target}`, an input of another pin")
      },
      Self::Invalid { message } => formatter.write_str(message),
    }
  }
}

/// An input or lookup path entry without a path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unresolved {
  /// What declares it. Flake inputs and tack pins may share a name.
  pub origin: InputOrigin,
  /// The input path joined by `/` (`self`, `nixpkgs`, `nix/nixpkgs`), or
  /// the lookup path entry.
  pub name:   String,
  /// Why it has no path.
  pub reason: Reason,
}

/// A missing input that [`fetch_input`] can fetch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fetchable<'a> {
  /// The lock that pins it.
  pub origin:     LockOrigin,
  /// Its [`Unresolved::name`].
  pub name:       &'a str,
  /// The store path it would have.
  pub store_path: &'a Path,
}

/// How discovery obtained the lookup path and fixed pin paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NixUse {
  /// Evaluation was disabled. Discovery used offline sources.
  Disabled,
  /// Nix was run.
  Asked,
  /// A cache hit avoided running Nix.
  Cached,
  /// Nix was missing or failed. See [`Discovery::warnings`].
  Failed,
}

/// The inputs of a workspace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Discovery {
  /// Present when the workspace contains a flake.nix.
  pub flake:       Option<flake::Snapshot>,
  /// Where the named inputs came from.
  pub source:      Option<InputOrigin>,
  /// Existing input directories by name, including the flake root as `self`.
  pub inputs:      BTreeMap<String, PathBuf>,
  /// Inputs of each source directory after resolving `follows`.
  pub nested:      BTreeMap<PathBuf, BTreeMap<String, PathBuf>>,
  /// Tack pins, even when the flake lock supplies the named inputs.
  pub tack:        Option<TackPins>,
  /// Named inputs except `self`, then unshadowed tack pins, then resolved
  /// entries from the effective `nix-path`.
  pub lookup_path: Vec<LookupEntry>,
  /// Inputs and entries without a path, in source order.
  pub unresolved:  Vec<Unresolved>,
  /// Messages for the user, shown once.
  pub warnings:    Vec<String>,
  /// How Nix took part.
  pub nix:         NixUse,
}

/// The pins of a tack project.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TackPins {
  /// The tack directory, holding `pins.toml` and the resolver
  /// (`default.nix`).
  pub dir:  PathBuf,
  /// Existing directories exported by the tack resolver, keyed by pin name.
  pub pins: BTreeMap<String, PathBuf>,
}

impl Discovery {
  /// Resolves `<target>`, such as `nixpkgs/lib`, against
  /// [`Discovery::lookup_path`] as Nix's `findFile` does.
  #[must_use]
  pub fn find_file(&self, target: &str) -> Option<PathBuf> {
    nib_analysis::find_file(&self.lookup_path, target, Path::exists)
  }

  /// Lists the missing inputs [`fetch_input`] can fetch, one per store path.
  #[must_use]
  pub fn fetchable(&self) -> Vec<Fetchable<'_>> {
    let mut seen = BTreeSet::new();
    self
      .unresolved
      .iter()
      .filter_map(|entry| {
        match &entry.reason {
          Reason::NotFetched { store_path } => {
            Some(Fetchable {
              origin: entry.origin.lock()?,
              name: &entry.name,
              store_path,
            })
          },
          _ => None,
        }
      })
      .filter(|input| seen.insert(input.store_path))
      .collect()
  }

  /// Builds analysis inputs using the caller's spelling of `root`.
  ///
  /// Flake arguments are indexed by source directory. Tack pins and
  /// lookup entries remain separate from the root flake's arguments.
  #[must_use]
  pub fn analysis_inputs(&self, root: &Path) -> Inputs {
    let mut flakes = BTreeMap::new();
    if self.source == Some(InputOrigin::Flake) {
      let own = self
        .inputs
        .iter()
        .filter(|(name, _)| name.as_str() != "self")
        .map(|(name, path)| (name.clone(), path.clone()))
        .collect::<BTreeMap<_, _>>();
      if let Some(canonical) = self.inputs.get("self") {
        flakes.insert(canonical.clone(), own.clone());
      }
      flakes.insert(root.to_owned(), own);
    }
    for (dir, inputs) in &self.nested {
      flakes.entry(dir.clone()).or_insert_with(|| inputs.clone());
    }
    let tack = self
      .tack
      .iter()
      .map(|tack| {
        (root.to_owned(), TackProject {
          dir:  tack_dir(root, &tack.dir),
          pins: tack.pins.clone(),
        })
      })
      .collect();
    Inputs {
      lookup_path: self.lookup_path.clone(),
      flakes,
      tack,
    }
  }
}

// Analysis compares paths using the caller's spelling of the workspace root.
fn tack_dir(root: &Path, dir: &Path) -> PathBuf {
  root
    .canonicalize()
    .ok()
    .and_then(|canonical| dir.strip_prefix(canonical).ok())
    .map_or_else(|| dir.to_owned(), |relative| root.join(relative))
}

/// Source location from a lock or pin file, before checking local availability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Location {
  /// A directory outside the store, used live.
  Local(PathBuf),
  /// A locked tree that `builtins.fetchTree` can fetch.
  Store { root: PathBuf, subdir: String },
  /// A tree that tack patches and adds to the store.
  Patched { root: PathBuf, subdir: String },
  /// A tree that Nix builds from a tack pin.
  Built { root: PathBuf, subdir: String },
  /// The output of a tack fixed pin, which Nix computes.
  Derived { pin: String },
  /// No location.
  Unavailable(Reason),
}

impl Location {
  /// Returns the location of `relative` inside this one, normalising `.`
  /// and `..` lexically, as Nix's canonical paths do.
  #[must_use]
  pub fn join(self, relative: &str) -> Self {
    match self {
      Self::Local(path) => Self::Local(normalise(&path.join(relative))),
      Self::Store { root, subdir } => {
        Self::Store {
          root,
          subdir: join_subdir(&subdir, relative),
        }
      },
      Self::Patched { root, subdir } => {
        Self::Patched {
          root,
          subdir: join_subdir(&subdir, relative),
        }
      },
      Self::Built { root, subdir } => {
        Self::Built {
          root,
          subdir: join_subdir(&subdir, relative),
        }
      },
      other @ (Self::Derived { .. } | Self::Unavailable(_)) => other,
    }
  }
}

fn join_subdir(subdir: &str, relative: &str) -> String {
  let joined = normalise(&Path::new("/").join(subdir).join(relative));
  joined
    .strip_prefix("/")
    .unwrap_or(&joined)
    .display()
    .to_string()
}

fn hashed(store_dir: &str, hash: &str, name: &str) -> Result<PathBuf, Reason> {
  let digest = store::parse_sha256(hash).ok_or_else(|| {
    Reason::Invalid {
      message: format!("unsupported hash `{hash}`"),
    }
  })?;
  store::source_path(store_dir, &digest, name).ok_or_else(|| {
    Reason::Invalid {
      message: format!("invalid store path for `{name}`"),
    }
  })
}

fn locked_tree(store_dir: &str, hash: &str, name: &str) -> Location {
  hashed(store_dir, hash, name).map_or_else(Location::Unavailable, |root| {
    Location::Store {
      root,
      subdir: String::new(),
    }
  })
}

/// One input found in a lock or pin file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Planned {
  /// Shortest path from the workspace root, empty for the flake itself.
  pub path:     Vec<String>,
  /// Where its source lies.
  pub location: Location,
  /// Whether it is a flake.
  pub flake:    bool,
  /// Its own inputs, each the [`Planned::path`] of the input it resolves
  /// to, or `None` when the lock file has no such input.
  pub inputs:   BTreeMap<String, Option<Vec<String>>>,
}

/// A tack fixed pin unpacked from a tarball, whose path Nix computes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FixedPin {
  /// The pin name, also the derivation name.
  pub name:   String,
  /// The locked URL.
  pub url:    String,
  /// The locked hash of the download.
  pub sha256: String,
}

/// What Nix answered, as cached.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LookupAnswer {
  /// The effective lookup path, as `prefix=path` or bare entries.
  pub nix_path: Vec<String>,
  /// The paths of fixed tarball pins, by pin.
  pub fixed:    BTreeMap<String, String>,
}

/// Builds a query for the lookup path and fixed tarball output paths.
///
/// Reading `builtins.nixPath` and derivation output paths in the dummy
/// store requires no fetch or build.
#[must_use]
pub fn lookup_expression(fixed: &[FixedPin]) -> String {
  let pins = fixed
    .iter()
    .map(|pin| (pin.name.clone(), pin))
    .collect::<BTreeMap<_, _>>();
  let mut expression = format!("let pins = {}", json_literal(&pins));
  let _ = write!(
    expression,
    "; in {{ nix_path = map (entry: (if entry.prefix == \"\" then \"\" else entry.prefix + \"=\") \
     + entry.path) builtins.nixPath; fixed = builtins.mapAttrs (name: pin: let raw = derivation \
     {{ inherit name; inherit (pin) url; builder = \"builtin:fetchurl\"; system = \"builtin\"; \
     outputHash = pin.sha256; outputHashAlgo = \"sha256\"; outputHashMode = \"flat\"; }}; \
     unpacked = derivation {{ inherit name; builder = \"builtin:unpack-channel\"; system = \
     \"builtin\"; src = raw; channelName = name; }}; in builtins.unsafeDiscardStringContext \
     unpacked.outPath + \"/\" + name) pins; }}"
  );
  expression
}

/// Fetches one locked input of the project at `root` into the store and
/// returns its path.
///
/// `name` is an [`Unresolved::name`], including nested flake inputs such as
/// `home-manager/nixpkgs`. May access the network and uses
/// [`crate::process::FETCH_TIMEOUT`].
///
/// # Errors
///
/// Returns an error if evaluation is disabled, the lock is unreadable or
/// invalid, `builtins.fetchTree` cannot fetch the input, or the fetched tree
/// has a different store path than the lock specifies.
pub fn fetch_input(
  section: &EvalSection,
  root: &Path,
  origin: LockOrigin,
  name: &str,
  cancel: &Cancel,
) -> Result<PathBuf, EvalError> {
  let run = Run::fetch(section, cancel)?;
  let env = &process_environment;
  let locked = match origin {
    LockOrigin::Flake => flake::fetch_attributes(root, name)?,
    LockOrigin::Tack => tack::fetch_attributes(&tack::directory(root, env), name)?,
  };
  let path = NixCli::new(&section.binary, run.limits)?.fetch_tree(&locked, &run)?;
  match expected_path(&locked, &store::store_dir(env)) {
    // Discovery would keep reporting the input as missing.
    Some(expected) if expected != path => Err(EvalError::FetchedElsewhere { path, expected }),
    _ => Ok(path),
  }
}

// Store path we expect this lock entry to land at.
fn expected_path(locked: &Map<String, Value>, store_dir: &str) -> Option<PathBuf> {
  let text = |key: &str| locked.get(key).and_then(Value::as_str);
  let digest = store::parse_sha256(text("narHash")?)?;
  store::source_path(store_dir, &digest, text("name").unwrap_or("source"))
}

fn process_environment(name: &str) -> Option<OsString> {
  std::env::var_os(name)
}

/// Discovers local inputs and lookup entries for `root`.
///
/// Uses the optional cache when querying Nix. Falls back to offline
/// discovery on failure. See [`Discovery::unresolved`] and
/// [`Discovery::warnings`].
#[must_use]
pub fn discover_inputs(root: &Path, section: &EvalSection, cache: Option<&Cache>) -> Discovery {
  discover_inputs_in(root, section, cache, &process_environment)
}

/// Runs [`discover_inputs`] with an explicit environment for discovery.
///
/// Passes its `NIX_PATH` to the lookup probe.
#[must_use]
pub fn discover_inputs_in(
  root: &Path,
  section: &EvalSection,
  cache: Option<&Cache>,
  env: Environment<'_>,
) -> Discovery {
  let root = root.canonicalize().unwrap_or_else(|_| root.to_owned());
  let store_dir = store::store_dir(env);
  let mut warnings = Vec::new();
  let (plan, flake) = flake::read(&root, &store_dir, &mut warnings);
  let reads = plan
    .into_iter()
    .chain(tack::read(&root, &store_dir, env, &mut warnings))
    .collect::<Vec<_>>();
  let fixed = reads
    .iter()
    .flat_map(|read| read.fixed.iter().cloned())
    .collect::<Vec<_>>();
  let content = if reads.is_empty() {
    String::from("none")
  } else {
    reads
      .iter()
      .map(|read| read.content.as_str())
      .collect::<Vec<_>>()
      .join(" ")
  };
  let (answer, nix) = if crate::enabled_in(env) {
    let nix_path = env("NIX_PATH");
    match ask(section, cache, &root, nix_path.as_ref(), &fixed, &content) {
      Ok((answer, cached)) => {
        (
          Some(answer),
          if cached {
            NixUse::Cached
          } else {
            NixUse::Asked
          },
        )
      },
      Err(error) => {
        warnings.push(format!(
          "cannot read the lookup path from `{}`. Using NIX_PATH. {}",
          section.binary,
          error_chain(&error)
        ));
        (None, NixUse::Failed)
      },
    }
  } else {
    (None, NixUse::Disabled)
  };
  let entries = answer.as_ref().map_or_else(
    || nix_path::offline_entries(env),
    |answer| answer.nix_path.clone(),
  );
  let fixed_paths = answer.map(|answer| answer.fixed);
  let mut discovery = Discovery {
    flake,
    source: None,
    inputs: BTreeMap::new(),
    nested: BTreeMap::new(),
    tack: None,
    lookup_path: Vec::new(),
    unresolved: Vec::new(),
    warnings,
    nix,
  };
  for read in reads {
    let resolved = resolve_planned(read.origin, &read.planned, fixed_paths.as_ref());
    discovery.unresolved.extend(resolved.unresolved);
    for (dir, inputs) in resolved.nested {
      discovery.nested.entry(dir).or_insert(inputs);
    }
    if read.origin == InputOrigin::Tack {
      discovery.tack = Some(TackPins {
        dir:  read.dir,
        pins: resolved.inputs.clone(),
      });
    }
    if discovery.source.is_none() {
      discovery.source = Some(read.origin);
      discovery.inputs = resolved.inputs;
    }
  }
  let registries = registry::Registries::read(env, &store_dir);
  let mut nix_entries = Vec::new();
  for entry in entries.iter().filter(|entry| !entry.is_empty()) {
    match nix_path::resolve(entry, &registries) {
      Ok(resolved) => nix_entries.push(resolved),
      Err(reason) => {
        discovery.unresolved.push(Unresolved {
          origin: InputOrigin::LookupPath,
          name: entry.clone(),
          reason,
        });
      },
    }
  }
  if discovery.source.is_none() {
    for entry in nix_entries.iter().filter(|entry| !entry.prefix.is_empty()) {
      if entry.path.is_dir() && !discovery.inputs.contains_key(&entry.prefix) {
        discovery
          .inputs
          .insert(entry.prefix.clone(), entry.path.clone());
      }
    }
    if !discovery.inputs.is_empty() {
      discovery.source = Some(InputOrigin::LookupPath);
    }
  }
  // Inside a flake or tack project `<nixpkgs>` conventionally means its
  // own nixpkgs, so its named inputs come before the configured lookup path.
  // Inputs read from the lookup path are in it already.
  let named = if discovery.source == Some(InputOrigin::LookupPath) {
    Vec::new()
  } else {
    let pins = discovery
      .tack
      .iter()
      .flat_map(|tack| &tack.pins)
      .filter(|(name, _)| !discovery.inputs.contains_key(*name));
    discovery
      .inputs
      .iter()
      .filter(|(name, _)| name.as_str() != "self")
      .chain(pins)
      .map(|(name, path)| {
        LookupEntry {
          prefix: name.clone(),
          path:   path.clone(),
        }
      })
      .collect()
  };
  discovery.lookup_path = named.into_iter().chain(nix_entries).collect();
  discovery
}

/// Inputs and cache dependencies read from one workspace source.
pub struct Read {
  pub origin:  InputOrigin,
  /// The directory holding its files.
  pub dir:     PathBuf,
  pub planned: Vec<Planned>,
  /// The fixed pins whose paths Nix computes.
  pub fixed:   Vec<FixedPin>,
  /// Content fingerprint included in the lookup key.
  pub content: String,
}

/// Lists flake and tack file names that trigger rediscovery.
pub fn watched_files() -> impl Iterator<Item = &'static str> {
  flake::FILES.iter().chain(tack::FILES).copied()
}

/// The planned inputs of one source, checked on disk.
#[derive(Default)]
struct Resolved {
  inputs:     BTreeMap<String, PathBuf>,
  nested:     BTreeMap<PathBuf, BTreeMap<String, PathBuf>>,
  unresolved: Vec<Unresolved>,
}

fn resolve_planned(
  origin: InputOrigin,
  planned: &[Planned],
  fixed: Option<&BTreeMap<String, String>>,
) -> Resolved {
  let mut out = Resolved::default();
  let resolved = planned
    .iter()
    .map(|input| (input.path.clone(), check(&input.location, fixed)))
    .collect::<BTreeMap<_, _>>();
  for input in planned {
    let name = if input.path.is_empty() {
      "self".to_owned()
    } else {
      input.path.join("/")
    };
    match resolved.get(&input.path) {
      Some(Ok(dir)) => {
        if input.path.len() <= 1 {
          out.inputs.insert(name, dir.clone());
        }
        if input.path.is_empty() {
          continue;
        }
        let own = input
          .inputs
          .iter()
          .filter_map(|(child, target)| {
            let target = resolved.get(target.as_ref()?)?.as_ref().ok()?;
            Some((child.clone(), target.clone()))
          })
          .collect::<BTreeMap<_, _>>();
        if !own.is_empty() {
          out.nested.entry(dir.clone()).or_insert(own);
        }
      },
      Some(Err(reason)) => {
        out.unresolved.push(Unresolved {
          origin,
          name,
          reason: reason.clone(),
        });
      },
      None => {},
    }
  }
  out
}

fn check(location: &Location, fixed: Option<&BTreeMap<String, String>>) -> Result<PathBuf, Reason> {
  let directory = |path: PathBuf| {
    if path.is_dir() {
      Ok(path)
    } else if path.exists() {
      Err(Reason::File)
    } else {
      Err(Reason::Missing { path })
    }
  };
  let stored = |root: &Path, subdir: &str, missing: Reason| {
    if root.exists() {
      directory(within(root, subdir))
    } else {
      Err(missing)
    }
  };
  match location {
    Location::Local(path) => {
      directory(path.clone())?;
      path
        .canonicalize()
        .map_err(|_| Reason::Missing { path: path.clone() })
    },
    Location::Store { root, subdir } => {
      stored(root, subdir, Reason::NotFetched {
        store_path: root.clone(),
      })
    },
    Location::Patched { root, subdir } => stored(root, subdir, Reason::NotMaterialized),
    Location::Built { root, subdir } => stored(root, subdir, Reason::NotBuilt),
    Location::Derived { pin } => {
      let path = fixed
        .and_then(|fixed| fixed.get(pin))
        .ok_or(Reason::NeedsNix)?;
      let path = PathBuf::from(path);
      match path.parent() {
        Some(output) if !output.exists() => Err(Reason::NotBuilt),
        _ => directory(path),
      }
    },
    Location::Unavailable(reason) => Err(reason.clone()),
  }
}

/// Combines the backend key, `NIX_PATH` and source fingerprints for a lookup.
#[must_use]
pub fn lookup_key(backend_key: &str, nix_path: Option<&OsString>, content: &str) -> String {
  let nix_path = nix_path.map_or_else(
    || "unset".to_owned(),
    |value| format!("{:016x}", fnv1a(value.as_encoded_bytes())),
  );
  format!("{backend_key}\nNIX_PATH {nix_path}\nsource {content}")
}

fn ask(
  section: &EvalSection,
  cache: Option<&Cache>,
  root: &Path,
  nix_path: Option<&OsString>,
  fixed: &[FixedPin],
  content: &str,
) -> Result<(LookupAnswer, bool), EvalError> {
  let backend = NixCli::new(&section.binary, Limits::from_config(section))?;
  let key = crate::hash_key(&lookup_key(&backend.cache_key(), nix_path, content));
  Cache::or_compute(cache, Some(root), "lookup", &key, || {
    backend.lookup(nix_path.map(OsString::as_os_str), fixed)
  })
}

pub(crate) fn within(root: &Path, subdir: &str) -> PathBuf {
  if subdir.is_empty() {
    root.to_owned()
  } else {
    root.join(subdir)
  }
}

fn text(value: &Value, key: &str) -> Option<String> {
  value.get(key).and_then(Value::as_str).map(str::to_owned)
}
