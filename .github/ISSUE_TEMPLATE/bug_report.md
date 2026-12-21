---
name: Bug report
about: Report a bug in the Sequentia node, command-line tools or desktop wallet
title: ''
labels: bug
assignees: ''

---

<!--
This tracker is for the code in this repository: the Sequentia node, its
command-line tools and the desktop wallet (`sequentia-qt`, in `src/qt/`).

SECURITY: do not report a vulnerability here. Report it privately:
https://github.com/ConcatenaLabs/Sequentia/blob/master/SECURITY.md

Before pasting output or logs, remove passwords, private keys and personal data.
-->

## What happened

<!-- Describe the problem. Add screenshots for a desktop wallet problem. -->

## What you expected

## Steps to reproduce

<!-- List the steps, and say how often they reproduce the problem. -->

1.

## Environment

- Chain (`testnet`, which is `-chain=test`, or `regtest`; name a custom chain such as `elementsregtest`):
- Program (`sequentiad` or `sequentia-qt`) and version (`-version`):
- Source of the binary (release download, or self-built at which commit):
- Operating system and version:

## Node state

<!-- Paste the output of each command (`sequentia-cli <command>`, or the console
in the desktop wallet). If the node does not start, say so. -->

`getblockchaininfo`:

```
```

`getanchorstatus`:

```
```

`getposfinality` (if the problem concerns block production or finality):

```
```

## Log excerpts

<!-- The lines of `debug.log` around the time of the problem. -->

```
```
