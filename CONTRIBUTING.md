# Contributing to Tahiti TypeScript/JavaScript Client

Thank you for your interest in `tahiti-client-ts` (`@petal-labs/tahiti-client`). This guide explains how to set up your environment, make changes, and open a pull request.

## Code of Conduct

Follow the rules in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all issues, pull requests, and discussions.

## Prerequisites

- **Node.js** — Use the version pinned in [`.nvmrc`](.nvmrc) (Node.js `>= 24.0.0`, which bundles OpenSSL `>= 3.5` for native hybrid `X25519MLKEM768` key exchange).
- **npm** — Run `npm ci` to install the locked `devDependencies` from `package-lock.json`.

## Workflow

1. Create a branch from an up-to-date `main`.
   - Issue work: `feature/issue-<number>-<short-slug>`
   - Bug fix: `fix/<short-slug>`
   - Documentation: `docs/<short-slug>`
2. Write failing tests first when fixing bugs or adding behavior, then make the smallest passing change.
3. Make small, focused commits with semantic messages, such as `feat(client): ...`, `fix(transport): ...`, or `docs(client): ...`.
4. Run all verification checks and dependency audits before pushing.
5. Open a pull request against `main` and wait for CI checks to pass.

## Security Coding Rules

Every pull request must follow these rules:

- **Zero runtime dependencies.** Keep `dependencies` absent from `package.json` and use only Node.js built-ins (`node:https`, `node:tls`, `node:crypto`, `node:net`).
- **Fail closed.** Reject non-HTTPS origins, missing or invalid CA roots, TLS versions below 1.3, `rejectUnauthorized: false`, unknown JSON fields, duplicate keys, prototype pollution keys (`__proto__`, `constructor`, `prototype`), trailing bytes, compressed responses, redirects, and oversized wire bodies.
- **Keep TLS 1.3 and hybrid PQC by default.** Never downgrade `minVersion`/`maxVersion` below `TLSv1.3` or hardcode a classical-only `ecdhCurve` in the default `"hybrid"` policy.
- **Keep strict TypeScript and clean declarations.** Maintain strict `tsconfig.json` with zero `any` in `src/` and zero leaked `@types/node` types in emitted `dist/*.d.ts`.
- **Do not log secrets or payloads.** Never expose private keys, certificates, URLs, headers, or untrusted request/response bodies in `TahitiClientError`, logs, or telemetry.

## Checks

Run these commands from the repository root:

```sh
npm run check
npm run test:live
npm audit --audit-level=high
```

## Protocol Changes

The canonical Tahiti HTTP protocol lives in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti). Do not change `protocol/openapi.yaml` or `protocol/fixtures/` independently here; update them upstream in `petal-labs/tahiti` first, sync `protocol/`, update typed models and decoders in `src/`, and verify the golden conformance suite passes.

## License

By contributing to `tahiti-client-ts`, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE).
