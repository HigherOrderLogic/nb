use std::{fs, path::Path};

use nib_analysis::{
  callee,
  origin,
  resolve::unparenthesise,
  source::Source,
  syntax::literal_string,
};

use super::prelude::*;
use crate::build::Build;

const KEY: &str = "disabledTests";

define_rule! {
  UNMATCHABLE_DISABLED_TEST {
    name: "unmatchable-disabled-test",
    summary: "`disabledTests` entry that pytest cannot match",
    category: Correctness,
    default: On(Warning),
    check: derivation(unmatchable),
  }
}

define_rule! {
  MISSING_DISABLED_TEST {
    name: "missing-disabled-test",
    summary: "`disabledTests` entry missing from the local source",
    category: Correctness,
    default: Off(Warning),
    check: derivation(missing),
  }
}

fn unmatchable<'a>(context: &mut Context<'a>, build: &Build<'a>) {
  for (entry, text) in entries(context, build) {
    let Some(test) = node_id_test(&text) else {
      continue;
    };
    context
      .report(
        trimmed_range(entry.syntax()),
        format!("`{text}` never matches, so it disables nothing"),
      )
      .note("`disabledTests` takes single names, `disabledTestPaths` takes `path.py::Class::test`")
      .fix(Fix::unsafe_(format!("Match `{test}` in any class"), vec![
        replace_node(entry.syntax(), format!("\"{test}\"")),
      ]));
  }
}

fn missing<'a>(context: &mut Context<'a>, build: &Build<'a>) {
  if !build.standard_dispatch()
    || ["patchPhase", "patches", "preUnpack", "prePatch"]
      .iter()
      .any(|k| callee::has_entry(build.drv.attrs, k))
  {
    return;
  }
  let mut candidates = entries(context, build);
  candidates.retain(|(_, text)| node_id_test(text).is_none() && is_plain_name(text));
  // Resolving the root also rejects custom unpacking.
  if candidates.is_empty() || Source::root(context.db, context.file, build.drv).is_none() {
    return;
  }
  // pytest can collect tests outside `sourceRoot`, so read the whole tree.
  let source = Source::of(context.db, context.file, build.drv);
  let Some(source) = source.and_then(|s| read_tree(&s.path)) else {
    return;
  };
  // Some releases leave their tests out.
  if !source.contains("def test") || inherits_unknown_tests(&source) {
    return;
  }
  for (entry, text) in candidates {
    if source.contains(&text.to_lowercase()) || may_be_generated(&text.to_lowercase(), &source) {
      continue;
    }
    let edit = remove_entry(context.text(), Element::Node(entry.syntax()));
    context
      .report(
        trimmed_range(entry.syntax()),
        format!("no test in the source matches `{text}`"),
      )
      .note("upstream may have renamed the test")
      .fix(Fix::unsafe_("Remove the entry", vec![edit]));
  }
}

/// Literal entries that reach pytest's `-k` through `pytestCheckHook`.
fn entries<'a>(context: &Context<'a>, build: &Build<'a>) -> Vec<(Expression<'a, 'a>, String)> {
  let Some(value) = callee::binding(build.drv.attrs, KEY).and_then(Binding::value) else {
    return Vec::new();
  };
  let hooked = build
    .hooks()
    .native_inputs
    .iter()
    .any(|input| input.rsplit('.').next() == Some("pytestCheckHook"));
  if !hooked || build.blocked_reader(KEY).is_some() {
    return Vec::new();
  }
  let mut result = Vec::new();
  let mut stack = vec![value];
  while let Some(value) = stack.pop() {
    match Expression::cast(unparenthesise(value.syntax())) {
      Some(Expression::List(list)) => {
        result.extend(
          list
            .items()
            .filter_map(|item| Some((item, literal_string(item.syntax())?))),
        );
      },
      Some(Expression::LetIn(expr)) => stack.extend(expr.body()),
      Some(Expression::With(with)) => stack.extend(with.body()),
      Some(Expression::Binary(op)) if op.operator() == Some(BinaryOperator::Concatenate) => {
        stack.extend(op.right());
        stack.extend(op.left());
      },
      // lib.optionals condition [ ... ]
      Some(Expression::Apply(call)) => {
        if let Some(Expression::Apply(inner)) = call.function()
          && let Some(head) = inner.function()
          && origin::of(context.db, context.file, head.syntax().id()).library("lists", "optionals")
        {
          stack.extend(call.argument());
        }
      },
      _ => {},
    }
  }
  result
}

/// Returns the last part of `Class::test` or `path.py::Class::test`.
///
/// `-k` compares an entry with the name of each file, class and test, and
/// none of those contains `::`. Test parameters can, as in `test[std::string]`.
fn node_id_test(entry: &str) -> Option<&str> {
  let id = entry.split('[').next()?;
  let (parents, test) = id.rsplit_once("::")?;
  let named = |s: &str| {
    s.bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
  };
  let is_id = test.starts_with("test")
    && is_identifier(test)
    && parents.split("::").all(|s| !s.is_empty() && named(s));
  is_id.then(|| &entry[parents.len() + 2..])
}

// Entries can also be expressions such as `a and not b`. Short names match
// almost anything.
fn is_plain_name(entry: &str) -> bool {
  entry.len() > 3 && is_identifier(entry)
}

fn is_identifier(s: &str) -> bool {
  !s.starts_with(|c: char| c.is_ascii_digit())
    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

// Frameworks derive names from the function, such as `test_a_1_x`,
// `test_a0` or `test_a__with_jit` from `test_a`.
fn may_be_generated(name: &str, source: &str) -> bool {
  let unnumbered = name.trim_end_matches(|c: char| c.is_ascii_digit());
  name
    .match_indices('_')
    .map(|(i, _)| name[..i].trim_end_matches('_'))
    .chain((unnumbered != name).then_some(unnumbered))
    .filter(|stem| stem.len() > 5)
    .any(|stem| has_word(source, stem))
}

/// Whether a test class has a base that `source` does not define. Such a base
/// can bring tests of its own.
fn inherits_unknown_tests(source: &str) -> bool {
  source.match_indices("class ").any(|(i, keyword)| {
    let line_start = source[..i].rfind('\n').map_or(0, |n| n + 1);
    let Some((name, rest)) = source[i + keyword.len()..].split_once('(') else {
      return false;
    };
    if !source[line_start..i].trim().is_empty() || !is_identifier(name) || !name.contains("test") {
      return false;
    }
    let bases = rest.split(')').next().unwrap_or_default();
    bases.split(',').map(str::trim).any(|base| {
      let base = base.split('[').next().unwrap_or_default();
      let base = base.rsplit('.').next().unwrap_or_default();
      // `metaclass=...` is not a base, and TestCase classes define no tests.
      is_identifier(base)
        && !base.is_empty()
        && !base.ends_with("testcase")
        && !matches!(base, "object" | "abc" | "generic" | "protocol")
        && !source.contains(&format!("class {base}("))
        && !source.contains(&format!("class {base}:"))
    })
  })
}

fn has_word(text: &str, word: &str) -> bool {
  let part = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
  text.match_indices(word).any(|(i, _)| {
    !text.as_bytes()[..i].last().is_some_and(part)
      && !text.as_bytes()[i + word.len()..].first().is_some_and(part)
  })
}

/// Lowercase names and contents of the files in `root`, since `-k` ignores
/// case. Returns `None` if any part is unreadable or the tree is too large.
fn read_tree(root: &Path) -> Option<String> {
  const LIMIT: usize = 64 * 1024 * 1024;
  let mut text = String::new();
  let mut pending = vec![root.to_owned()];
  while let Some(dir) = pending.pop() {
    for entry in fs::read_dir(dir).ok()? {
      let entry = entry.ok()?;
      let kind = entry.file_type().ok()?;
      text.push_str(&entry.file_name().to_string_lossy());
      text.push('\n');
      if kind.is_dir() {
        pending.push(entry.path());
      } else if kind.is_file() {
        if text.len() as u64 + entry.metadata().ok()?.len() > LIMIT as u64 {
          return None;
        }
        text.push_str(&String::from_utf8_lossy(&fs::read(entry.path()).ok()?));
        text.push('\n');
      }
    }
  }
  text.make_ascii_lowercase();
  Some(text)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn node_ids() {
    assert_eq!(node_id_test("TestA::test_b"), Some("test_b"));
    assert_eq!(
      node_id_test("tests/test_a.py::TestA::test_b[x::y]"),
      Some("test_b[x::y]")
    );
    for name in [
      "test_b",
      "TestA",
      "test_b[std::string]",
      "std::string",
      "::test_b",
      "a::b",
    ] {
      assert_eq!(node_id_test(name), None, "{name}");
    }
  }

  #[test]
  fn generated_names() {
    let source = "def test_solve(self): ...\ndef test_solver_two(): ...";
    assert!(may_be_generated("test_solve__with_jit", source));
    assert!(may_be_generated("test_solve_1_small", source));
    assert!(may_be_generated("test_solve12", source));
    assert!(!may_be_generated("test_solver_three", source));
  }

  #[test]
  fn inherited_tests() {
    let known = "class base:\n  pass\nclass testa(base, parameterized.testcase, metaclass=m):\n";
    assert!(!inherits_unknown_tests(known));
    assert!(!inherits_unknown_tests(
      "class other(dep.mixin):\n# a class test(dep.mixin)\n"
    ));
    assert!(inherits_unknown_tests(
      "class testa(\n  dep.testmixin,\n  absltest.testcase,\n):\n"
    ));
  }
}
