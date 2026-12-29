//! Fetching a missing locked tree uses the network. Require evaluation
//! and an explicit action or acceptance of the folder prompt.

use std::path::{Path, PathBuf};

use gen_lsp_types as lsp;
use serde_json::Value;

use crate::{Document, Error, Snapshot, handlers::command::Background};

/// Takes `[root]` and fetches every missing input for that project.
pub(crate) const COMMAND: &str = "nib.fetchInput";

#[must_use]
pub(crate) fn command(title: String, root: &Path) -> lsp::Command {
  super::command(title, COMMAND, vec![Value::String(
    root.display().to_string(),
  )])
}

/// Offers to fetch every missing input of the project `document` is in.
#[must_use]
pub(super) fn missing(snapshot: &Snapshot, document: &Document) -> Option<lsp::CodeAction> {
  if !document.analysed || !nib_eval::enabled() {
    return None;
  }
  let (root, discovery) = snapshot.project_of(&document.path)?;
  let title = match discovery.fetchable().len() {
    0 => return None,
    1 => "Fetch missing input".to_owned(),
    count => format!("Fetch missing inputs ({count})"),
  };
  Some(lsp::CodeAction {
    title: title.clone(),
    kind: Some(super::FETCH_INPUTS),
    command: Some(command(title, root)),
    ..Default::default()
  })
}

/// Fetch missing locked trees serially, rediscover inputs and return the store
/// paths.
pub(crate) fn run(
  snapshot: Snapshot,
  arguments: &[Value],
  token: Option<lsp::ProgressToken>,
) -> Result<Value, Error> {
  let [Value::String(root)] = arguments else {
    return Err(Error::invalid_params(format!(
      "`{COMMAND}` expects a project root"
    )));
  };
  let root = PathBuf::from(root);
  let inputs = snapshot
    .inputs
    .iter()
    .find(|(folder, discovery)| {
      *folder == root || discovery.inputs.get("self").is_some_and(|own| *own == root)
    })
    .map(|(_, discovery)| discovery.fetchable())
    .unwrap_or_default()
    .into_iter()
    .map(|input| (input.origin, input.name.to_owned()))
    .collect::<Vec<_>>();
  let title = match inputs.as_slice() {
    [] => return Ok(Value::Array(Vec::new())),
    [(origin, name)] => format!("Fetching {origin} `{name}`"),
    _ => format!("Fetching {} inputs", inputs.len()),
  };
  let eval = (*snapshot.eval).clone();
  let background = Background::begin(&snapshot, token, title);
  // Fetching may take minutes and needs no database.
  drop(snapshot);
  let mut paths = Vec::new();
  let mut failures = Vec::new();
  for (origin, name) in &inputs {
    if background.cancel().is_cancelled() {
      break;
    }
    if inputs.len() > 1 {
      background.progress(format!("{origin} `{name}`"));
    }
    match nib_eval::fetch_input(&eval, &root, *origin, name, background.cancel()) {
      Ok(path) => paths.push(path.display().to_string()),
      Err(error) => {
        failures.push(format!(
          "fetching {origin} `{name}`: {}",
          nib_eval::error_chain(&error)
        ));
      },
    }
  }
  // What is in the store now may resolve more inputs.
  background.outbox().rediscover();
  if !failures.is_empty() || background.cancel().is_cancelled() {
    return Err(background.fail(if failures.is_empty() {
      "cancelled".to_owned()
    } else {
      failures.join("; ")
    }));
  }
  background.end(match paths.as_slice() {
    [path] => format!("fetched to {path}"),
    _ => format!("fetched {} inputs", paths.len()),
  });
  Ok(Value::from(paths))
}
