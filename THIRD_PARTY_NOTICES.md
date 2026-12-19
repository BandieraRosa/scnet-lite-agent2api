# Third-party notices

## Agent2API WASM SDK

- Project: [ProvidersPlugin/Agent2Providers](https://github.com/ProvidersPlugin/Agent2Providers)
- Usage: compiled against `agent2api-wasm-sdk` from the repository's `main` branch.
- License: AGPL-3.0-only; see [licenses/Agent2Providers-AGPL.txt](licenses/Agent2Providers-AGPL.txt) and the upstream [LICENSE](https://github.com/ProvidersPlugin/Agent2Providers/blob/main/LICENSE).
- The Cargo lockfile pins the resolved revision.

## SCNet provider protocol reference

- Project: [1720609125/scnet-agent2api](https://github.com/1720609125/scnet-agent2api)
- Usage: protocol flow, endpoint paths, quota/check-in parsing, and error handling were adapted from this project.
- License: AGPL-3.0-only (as declared in the upstream repository).
- Modifications for this plugin: renamed package/provider label; added Web Cookie login; changed the login surface to Web Cookie / SMS / API Key; removed account-password and credential-file login; removed device activity coupon exposure; updated manifests and documentation.

## SCNet

SCNet, 超算互联网, 曙光 and related names or marks belong to their respective owners. This is an independent community plugin and is not endorsed by or affiliated with SCNet or Agent2API.
