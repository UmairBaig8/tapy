## Summary

<!-- Briefly explain what this PR changes and why. -->

## Related Issue

<!-- Fixes #(issue) -->

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature / built-in driver
- [ ] Performance or low-token optimization
- [ ] Documentation / website / DX improvement

## Engineering Checklist

- [ ] `cargo test` passes with **0 warnings**
- [ ] `Cargo.toml` keeps **0 external Cargo dependencies**
- [ ] Any new actions enforce `SafetyTier::Read` / `Mutate` / `Destructive` properly
- [ ] Sensitive values (tokens, passwords, `.env` secrets) are redacted
- [ ] If Swift helpers were touched, `swiftc -O` compiles with **0 warnings**
- [ ] Docs (`README.md`, `CHANGELOG.md`, `docs/index.html`) updated where applicable
