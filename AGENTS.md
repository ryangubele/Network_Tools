# Testing before publication

```powershell
pwsh -NoProfile -File ./tests/Invoke-CI.ps1
```

Run this from the repository root on the commit you plan to publish. Collect the results from Windows and Ubuntu, then verify them with `-VerifyResults` before pushing. Publication requires `FULL CI PASS` for that exact commit. `HOST PASS` reports the jobs covered by one host. Use `-Partial -Tag <tag>` for a focused edit-time check.

See [CI and testing](docs/ci-and-testing.md) for setup and result verification.
