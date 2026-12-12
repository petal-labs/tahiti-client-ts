## Summary

<!-- Explain what changed, why it changed, and its effect on callers. -->

Closes #

## Verification

<!-- List the exact commands used to validate this change. -->

- [ ] `npm run check` (`typecheck`, `build`, `test:unit`, `test:package`)
- [ ] `npm run test:live`
- [ ] `npm audit --audit-level=high`

## Checklist

- [ ] The change is focused and described clearly.
- [ ] New behavior and error paths are covered by tests.
- [ ] `README.md` and `CHANGELOG.md` are updated where needed.
- [ ] Zero runtime dependencies remain in `package.json`.
- [ ] No TLS downgrade, `rejectUnauthorized: false`, ambient root fallback, or `any` types were introduced.
- [ ] No secrets, credentials, or sensitive data are included.
- [ ] Any breaking changes or compatibility notes are documented.
