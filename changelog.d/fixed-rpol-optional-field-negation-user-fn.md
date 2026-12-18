### Fixed

- rpol `optional-field-negation` lint: follow user-defined `fn` return-expression dependencies instead of treating every call as strict in all arguments, avoiding false positives when a function ignores an optional argument (directly or through a `let` binding).
