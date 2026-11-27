# Planted-flaw test repository (RepoGuard)

Deliberately insecure Express API used to measure RepoGuard. **All keys are fake.** Do not deploy.

| Planted flaw | Expected finding | Severity |
|---|---|---|
| Fake key `sk_test_FAKE123` in `src/config.js` | Secret exposed in code | High |
| `DELETE /events/:id` with no auth middleware | Missing authorization | High |
| `cors({ origin: '*' })` in `src/server.js` | Wildcard CORS | Medium |
| `lodash@4.17.20` | Vulnerable dependency | Medium |
| `Dockerfile` with no `USER` line | Container runs as root | Medium |
| Unused `moment` + 20+ `console.log` calls | Code-health cleanup | Low |
