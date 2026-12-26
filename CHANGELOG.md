# Changelog

## 0.2.0

### Changed

- Text with no diff markers is checked as new code.
- Room commands that would do nothing now answer with an error.

### Fixed

- More SQL built from strings, `os.system(variable)` and `innerHTML = variable`
  are flagged.
- The HTTP check matches local hosts exactly.
- Added lines starting with `++` are checked; plain unified diffs name files.
- Sensitive file names match whole words (`tokenizer.rs` is not flagged).
- A blocking alarm is no longer overwritten by a weaker one.
- File names are cleaned before they go into the report.
