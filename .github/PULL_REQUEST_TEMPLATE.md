<!--
Pull requests go to https://github.com/ConcatenaLabs/Sequentia against `master`.
Read CONTRIBUTING.md first:
https://github.com/ConcatenaLabs/Sequentia/blob/master/CONTRIBUTING.md

GUI changes (`src/qt/`) belong in this repository too. The `build_and_test_qt`
CI job compiles the desktop wallet and runs the Qt tests.

Do not report or fix a vulnerability in a public pull request. See
https://github.com/ConcatenaLabs/Sequentia/blob/master/SECURITY.md
-->

## What and why

<!-- What does this change, and what problem does it solve? Link the issue it
fixes. For a bug fix, say how to reproduce the bug and why this fixes it. -->

## Testing

<!-- Which unit (`src/test/`), functional (`test/functional/`) or Qt
(`src/qt/test/`) tests cover the change, and what did you run? Run the
Sequentia functional tests (`feature_pos_*`, `feature_any_asset_fee*`,
`feature_bitcoin_anchoring*`, ...) before submitting consensus-adjacent
changes. -->

## Consensus impact

<!-- Say "None" if no block or transaction changes validity. Otherwise say which
become valid or invalid, and confirm the following (see CONTRIBUTING.md):

- A rule that can reject a block has an activation height. A rule that only
  accepts more has none.
- `_CLIENT_VERSION_MINOR` in `configure.ac` is bumped in this pull request.
- A fresh chain gets the rule from genesis.
-->
