`pytestCheckHook` passes `disabledTests` to `pytest -k`, which compares each
entry with the names of files, classes and tests. No name contains `::`
therefore `Class::test` disables nothing.

Use the test's name, or put `path/to/test.py::Class::test` in
`disabledTestPaths` if another class has a test with the same name.
