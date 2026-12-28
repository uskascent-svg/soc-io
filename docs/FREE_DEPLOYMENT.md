# Free deployment model

SOC-IO is designed to keep recurring infrastructure cost at ₹0. The public GitHub Pages site is a static report viewer; it is not a hosted ingestion API or a shared SOC backend.

## What can be hosted publicly for free

- The static dashboard in `dashboard/` can be published with GitHub Pages.
- The public dashboard can load a report file selected by an analyst in their browser.
- The dashboard does not upload selected files or make network requests.
- The source code, tests, examples and release history remain in GitHub.

## What remains local

- The Python CLI and detection engine run on the analyst's machine.
- SQLite data stays in the local `data/` directory.
- Local collectors (including the opt-in Windows Sysmon collector) run on authorized endpoints.
- Real logs and investigation evidence should not be uploaded to a public repository or public static host.

## Why there is no public API in the zero-cost baseline

A continuously available backend with durable shared database storage requires compute, network, backup and operational controls. Free hosting tiers can sleep, impose quotas, change terms or remove persistent storage. SOC-IO will not claim a reliable public backend or durable cloud persistence until a provider's current free limits and data guarantees are verified.

The zero-cost baseline therefore uses a public static dashboard plus local CLI/API capability. A future optional backend can be added behind an explicit deployment profile, but must not be required for core functionality.

## Enable GitHub Pages

1. Open repository Settings → Pages.
2. Under Build and deployment, select GitHub Actions as the source.
3. Merge the Pages workflow to `main`.
4. Run the workflow from Actions if it does not start automatically.
5. Confirm the deployment environment reports the published URL.

Expected project URL: `https://uskascent-svg.github.io/soc-io/`.

## Data handling

Treat event logs, usernames, IP addresses, hostnames, process command lines and incident reports as sensitive. Use synthetic or authorized telemetry only. Do not commit secrets or real production logs. The public site is a static viewer and must never be treated as an access-control boundary.
