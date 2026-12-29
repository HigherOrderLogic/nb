//! Discover inputs of each folder's project on startup and when folders,
//! watched input files or `[eval]` change. Only the latest discovery updates
//! analysis.

use std::{
  collections::HashSet,
  path::{Path, PathBuf},
  sync::Arc,
};

use crossbeam_channel::Sender;
use nib_config::EvalSection;
use nib_eval::{Discovery, LockOrigin, NixUse};

use crate::{
  handlers::code_action::fetch_input,
  server,
  worker::{Question, Requests, Tagged, Update, start},
};

/// How the server finds its inputs.
#[derive(Clone, Debug, Default)]
pub enum InputsSource {
  /// Discover inputs from lock files, tack pins and Nix lookup paths.
  #[default]
  Discover,
  /// Skip discovery and use no inputs.
  None,
  /// Deliver the same prepared discovery for every project.
  Given(Box<Discovery>),
}

/// Discoveries by project root in workspace order, including unresolved inputs.
pub(crate) type Found = Arc<[(PathBuf, Discovery)]>;

pub(crate) type Discovered = Tagged<Found>;

pub(crate) struct Inputs {
  found:    Found,
  table:    nib_analysis::Inputs,
  source:   InputsSource,
  requests: Requests,
  /// The roots the newest request was made for.
  roots:    Vec<PathBuf>,
  /// The folders and missing store paths the user was asked about.
  asked:    HashSet<(PathBuf, PathBuf)>,
}

impl Inputs {
  #[must_use]
  pub(crate) fn new(source: InputsSource) -> Self {
    Self {
      found: Arc::default(),
      table: nib_analysis::Inputs::default(),
      source,
      requests: Requests::default(),
      roots: Vec::new(),
      asked: HashSet::new(),
    }
  }

  #[must_use]
  pub(crate) fn found(&self) -> Found {
    Arc::clone(&self.found)
  }

  #[must_use]
  pub(crate) fn table(&self) -> nib_analysis::Inputs {
    self.table.clone()
  }

  /// Reuse the last request for unchanged `roots` and `[eval]` unless forced by
  /// a file change.
  pub(crate) fn sync(
    &mut self,
    roots: Vec<PathBuf>,
    section: &EvalSection,
    force: bool,
    sender: &Sender<server::Event>,
  ) -> Update {
    let force = force || self.roots != roots;
    let Some(generation) = self.requests.start(section, force) else {
      return Update::default();
    };
    self.roots.clone_from(&roots);
    let given = match &self.source {
      InputsSource::None => return Update::default(),
      InputsSource::Discover => None,
      InputsSource::Given(discovery) => Some((**discovery).clone()),
    };
    let section = section.clone();
    let work = move || {
      let cache = nib_eval::Cache::user();
      roots
        .into_iter()
        .map(|root| {
          let discovery = given
            .clone()
            .unwrap_or_else(|| nib_eval::discover_inputs(&root, &section, cache.as_ref()));
          (root, discovery)
        })
        .collect()
    };
    start("inputs", generation, work, sender, server::Event::Inputs)
  }

  /// Discard stale results before updating the table or prompting.
  pub(crate) fn report(&mut self, discovered: Discovered) -> Update {
    let mut update = Update::default();
    if !self.requests.is_newest(&discovered) {
      return update;
    }
    for (folder, discovery) in discovered.value.iter() {
      update.warnings.extend(discovery.warnings.iter().cloned());
      update.messages.push(describe(folder, discovery));
      update
        .questions
        .extend(self.ask_to_fetch(folder, discovery));
    }
    let mut table = nib_analysis::Inputs::default();
    for (folder, discovery) in discovered.value.iter() {
      table.extend(discovery.analysis_inputs(folder));
    }
    self.found = discovered.value;
    if self.table != table {
      self.table = table;
      update.changed = true;
    }
    update
  }

  /// With evaluation enabled, offers to fetch missing locked inputs, once per
  /// folder until a new store path is missing.
  fn ask_to_fetch(&mut self, folder: &Path, discovery: &Discovery) -> Option<Question> {
    if discovery.nix == NixUse::Disabled {
      return None;
    }
    let fetchable = discovery.fetchable();
    let mut any_new = false;
    for input in &fetchable {
      any_new |= self
        .asked
        .insert((folder.to_owned(), input.store_path.to_owned()));
    }
    if !any_new {
      return None;
    }
    let groups = [
      (LockOrigin::Flake, "flake input", "flake inputs"),
      (LockOrigin::Tack, "tack pin", "tack pins"),
    ]
    .into_iter()
    .filter_map(|(origin, singular, plural)| {
      let names = fetchable
        .iter()
        .filter(|input| input.origin == origin)
        .map(|input| input.name)
        .collect::<Vec<_>>();
      match names.as_slice() {
        [] => None,
        [name] => Some(format!("{singular} {name}")),
        _ => Some(format!("{plural} {}", names.join(", "))),
      }
    })
    .collect::<Vec<_>>();
    Some(Question {
      message: format!(
        "{} is missing {} from the Nix store",
        folder.display(),
        groups.join(" and ")
      ),
      actions: vec![fetch_input::command("Fetch inputs".to_owned(), folder)],
    })
  }
}

fn describe(folder: &Path, discovery: &Discovery) -> String {
  let mut names = discovery
    .inputs
    .keys()
    .filter(|name| name.as_str() != "self")
    .map(String::as_str)
    .collect::<Vec<_>>();
  names.sort_unstable();
  let source = discovery
    .source
    .map_or_else(|| "none".to_owned(), |origin| format!("{origin:?}"));
  let mut message = format!(
    "inputs of {} from {source}: {}; {} lookup path entries",
    folder.display(),
    if names.is_empty() {
      "none".to_owned()
    } else {
      names.join(", ")
    },
    discovery.lookup_path.len()
  );
  if !discovery.unresolved.is_empty() {
    let unresolved = discovery
      .unresolved
      .iter()
      .map(|entry| format!("{} {} ({})", entry.origin, entry.name, entry.reason))
      .collect::<Vec<_>>();
    message.push_str("; unresolved: ");
    message.push_str(&unresolved.join(", "));
  }
  message
}
