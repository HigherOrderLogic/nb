use nib_analysis::{
  callee,
  origin,
  resolve::unparenthesise,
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
  let named = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b));
  let is_id = test.starts_with("test")
    && is_identifier(test)
    && parents.split("::").all(|s| !s.is_empty() && named(s));
  is_id.then(|| &entry[parents.len() + 2..])
}

fn is_identifier(s: &str) -> bool {
  !s.starts_with(|c: char| c.is_ascii_digit())
    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn node_ids() {
    assert_eq!(node_id_test("TestA::test_b"), Some("test_b"));
    assert_eq!(node_id_test("tests/test_a.py::TestA::test_b[x::y]"), Some("test_b[x::y]"));
    for name in ["test_b", "TestA", "test_b[std::string]", "std::string", "::test_b", "a::b"] {
      assert_eq!(node_id_test(name), None, "{name}");
    }
  }
}
