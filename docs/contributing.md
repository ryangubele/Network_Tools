# Contributing

## Local development

1. Clone the repository and create a branch for your change.
2. Import the module from your working copy after each edit:

   ```powershell
   Import-Module ./Network-Tools.psd1 -Force
   ```

3. Run the Pester suite before opening a pull request:

   ```powershell
   Import-Module Pester -RequiredVersion 5.9.1
   Invoke-Pester -Path ./tests/Network-Tools.Tests.ps1
   ```

   For changes to `Invoke-BandwidthTest`, also run the relevant bandwidth scripts described in [CI and testing](ci-and-testing.md#bandwidth-test-scripts).

## Where things live

- Module code is in `features/`, with one file for each feature. `Network-Tools.psm1` loads those files in order and exports the public commands. See [Feature files](overview.md#feature-files) for what each one holds.
- All feature files share one module scope, so any of them can use another's private functions and `$script:` variables. Put general shared helpers in `Common.ps1`, terminal helpers in `Terminal.ps1`, and elevation and authorization helpers in `Elevation.ps1`. Add a load line in `Network-Tools.psm1` for each new feature file.
- Before a command saves a file for the user or for another machine, check the path with `Assert-NetworkToolsOutputPath`. It refuses the folders that hold the module and its cache. Do this before the run starts, and add the command to the `Where files are saved` tests.
- Save files that the module keeps in the user's folders with `Save-NetworkToolsUserFile`, or with `UserFiles` from C#. They replace a file in one step and keep root from leaving files that the user can't delete.
- In a feature file, find bundled files from `$script:NetworkToolsRoot`. `$PSScriptRoot` is the `features` folder there.
- New public commands must be added to `FunctionsToExport` (and `AliasesToExport` for aliases) in `Network-Tools.psd1` and to the `Export-ModuleMember` line at the end of `Network-Tools.psm1`.
- Web UI forms and result columns are defined in `web/tools.json`; the page itself is `web/index.html`, `web/app.js`, and `web/app.css`.
- Tests are in `tests/Network-Tools.Tests.ps1`. See [CI and testing](ci-and-testing.md).
- Documentation is in `docs/`, indexed from the root `README.md`. Update the matching page when you change a command's parameters or behavior.

## Pull requests

- Target `main`.
- Keep each pull request focused on one change, and describe what changed and how you tested it.
- CI must pass on both Ubuntu and Windows, along with the bandwidth smoke tests.

Automatic stream selection in `Invoke-BandwidthTest` is experimental, and improvements are welcome. A comparison of automatic mode and a fixed `-Streams` count on the same path is especially useful. See [Bandwidth test](tools/invoke-bandwidthtest.md#running-a-test).

## Adding a domain verification vendor

Add one entry to `data/txt-verification-providers.v1.json` (a `name`, a `match` type, and a `value`), keep the list sorted, and update its `updated` date. No code change or release is needed, because installed modules pull the file from `main`. Prefer the plain match types and use `regex` only when they can't describe the token. A structural change to the file, including a new match type, needs a new schema version and file name, such as `v2`. See [Domain verification vendor list](tools/invoke-dnsquery.md#domain-verification-vendor-list). Add a test fixture to the `labels <Label> verification token` cases in `tests/Network-Tools.Tests.ps1` when the vendor publishes a recognizable record.

## Maintenance scripts

| Script | Purpose |
|---|---|
| `scripts/Update-OuiMap.ps1` | Downloads the IEEE MA-L, MA-M, and MA-S registries and rewrites `data/oui-map.csv` (or `-OutputPath`). |
| `scripts/Set-PSGalleryCredential.ps1` | Stores a PowerShell Gallery API key (`-ApiKey`) as an encrypted credential under `~/.config/Network-Tools/`. |
| `scripts/Publish-ModuleToPSGallery.ps1` | Publishes the module with the saved credential. Refuses to publish unless the manifest version is greater than the published version. Copies the files listed in the script's `$packagePaths` to a temporary folder, checks that the copy imports, and publishes it. Only files that git tracks are included, so `git add` new files first. `-OutputPath` builds the package in a folder without uploading it. |

## Notes

This module is focused on practical network workflows. If behavior needs to be stricter for production use, the tests are already set up so changes can be validated quickly.
