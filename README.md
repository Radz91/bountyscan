# BountyScan

A small, dependency-free static scanner that flags common risk patterns in
Solidity and JavaScript code. It is a triage aid for bug bounty hunters and
builders who want a fast first pass over a new codebase before reading it by
hand.

BountyScan is not an auditor and a clean result is not a proof of safety.
Every finding needs human review and an empirical test before it is reported.

## Why

Bug bounty work starts with reading unfamiliar code under time pressure.
The first hour is usually spent grepping for the same handful of dangerous
patterns. BountyScan automates that first pass, explains why each pattern
matters, and keeps the output short enough to act on.

## Install

No dependencies. Python 3.9 or newer.

```bash
git clone https://github.com/Radz91/bountyscan.git
cd bountyscan
python3 bountyscan.py examples/VulnerableVault.sol
```

## Usage

```bash
# Scan one file
python3 bountyscan.py contracts/Vault.sol

# Scan a directory (skips node_modules and .git)
python3 bountyscan.py contracts/

# Machine-readable output for CI or other tools
python3 bountyscan.py contracts/ --json

# Fail the build when a high or critical pattern appears
python3 bountyscan.py contracts/ --fail-on high
```

## Rules

| ID    | Severity | Pattern                                             |
|-------|----------|-----------------------------------------------------|
| BS001 | high     | `tx.origin` used for authentication                 |
| BS002 | high     | `delegatecall` to an untrusted target               |
| BS003 | medium   | `selfdestruct` present                              |
| BS004 | high     | Unchecked low-level `call` or `send` return value   |
| BS005 | medium   | Value sent with `call`, reentrancy review hint      |
| BS006 | critical | Hardcoded private key pattern                       |
| BS007 | low      | `block.timestamp` used for randomness or deadlines  |
| BS008 | high     | `eval` with dynamic input                           |

Comment lines are ignored. Each finding includes the file, line, the matched
code, and a short explanation of the risk and the usual fix.

## Example output

```text
[HIGH] BS001 tx.origin authentication (examples/VulnerableVault.sol:13)
    require(tx.origin == owner, "not owner");
    tx.origin can be spoofed through a phishing contract. Use msg.sender for authentication.
```

See `examples/VulnerableVault.sol` for a flagged contract and
`examples/SafeVault.sol` for the safer version.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- More rules: unchecked ERC20 transfers, `approve` race hints, weak access
  control on `initialize`, and proxy upgrade patterns.
- An optional AI review pass that explains a finding in context, suggests a
  proof of concept, and drafts a fix. The scanner stays deterministic and
  offline by default; the AI layer is opt-in.
- SARIF output for GitHub code scanning.

## License

MIT. See [LICENSE](LICENSE).

Built by [@Radzshinwoo](https://x.com/Radzshinwoo).
