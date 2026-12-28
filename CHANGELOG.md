# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.32](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.31...v0.0.32) - 2025-08-27

### Fixed

- Remove need for openssl

## [0.0.31](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.30...v0.0.31) - 2025-08-26

### Other

- Update openidconnect 4.x usage
- Merge branch 'nix-sdk-stub' into renovate/openidconnect-4.x
- remove deprecated stub
- *(deps)* lock file maintenance ([#221](https://github.com/philipcristiano/rust_service_conventions/pull/221))
- *(deps)* lock file maintenance ([#220](https://github.com/philipcristiano/rust_service_conventions/pull/220))
- *(deps)* lock file maintenance ([#219](https://github.com/philipcristiano/rust_service_conventions/pull/219))
- *(deps)* lock file maintenance ([#218](https://github.com/philipcristiano/rust_service_conventions/pull/218))
- *(deps)* lock file maintenance ([#216](https://github.com/philipcristiano/rust_service_conventions/pull/216))
- *(deps)* lock file maintenance ([#215](https://github.com/philipcristiano/rust_service_conventions/pull/215))
- *(deps)* lock file maintenance ([#214](https://github.com/philipcristiano/rust_service_conventions/pull/214))
- *(deps)* update rust crate toml to 0.9.0 ([#213](https://github.com/philipcristiano/rust_service_conventions/pull/213))
- *(deps)* lock file maintenance ([#211](https://github.com/philipcristiano/rust_service_conventions/pull/211))
# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.44](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.43...v0.0.44) - 2026-12-28

### Fixed

- *(deps)* update rust crate email_address to 0.3.0
- *(deps)* update rust crate maud to 0.28.0

### Other

- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.43](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.42...v0.0.43) - 2026-11-18

### Fixed

- Adjust feature flags for otel
- *(deps)* update rust crate tracing-opentelemetry to 0.34.0

### Other

- Merge remote-tracking branch 'origin/renovate/opentelemetry-rust-monorepo'
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.42](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.41...v0.0.42) - 2026-08-14

### Fixed

- Set parent when span is created

## [0.0.41](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.40...v0.0.41) - 2026-08-13

### Fixed

- *(otel)* Log error if set_parent fails
- Use otel-http to header extraction

### Other

- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* update actions/checkout digest to f548e57
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* update actions/checkout digest to 3d3c42e
- *(deps)* update actions/checkout digest to e8d4307

## [0.0.40](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.39...v0.0.40) - 2026-06-15

### Fixed

- *(deps)* update rust crate tower-http to 0.7.0

### Other

- *(deps)* update actions/checkout digest to df4cb1c

## [0.0.39](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.38...v0.0.39) - 2026-05-28

### Added

- oidc: Specify custom claims

### Other

- Merge remote-tracking branch 'origin/renovate/tracing-opentelemetry-0.x'
- Merge remote-tracking branch 'origin/renovate/opentelemetry-rust-monorepo'
- *(deps)* update actions/checkout digest to 900f221
- Expand jwt example for checking authorization of JWT

## [0.0.38](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.37...v0.0.38) - 2026-04-29

### Added

- JWT feature for signing/verifying URLs

### Other

- Merge pull request 'chore: Factor out the nix rust build action' ([#27](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/27)) from reusable-actions into main
- Factor out the nix rust build action

## [0.0.37](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.36...v0.0.37) - 2026-04-16

### Fixed

- Remove reqwest from direct dependencies

### Other

- Expand CI to run tests more inclusively

## [0.0.36](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.35...v0.0.36) - 2026-04-16

### Fixed

- Use tls-aws-lc roots instead of native

### Other

- *(deps)* update actions/checkout digest to 0c366fd
- Pin workflow actions

## [0.0.35](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.34...v0.0.35) - 2026-04-11

### Other

- Cleanup code to reduce duplication

## [0.0.34](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.33...v0.0.34) - 2026-04-05

### Fixed

- *(deps)* update rust crate reqwest to v0.13.2
- *(deps)* update rust crate tracing-opentelemetry to 0.32.0

### Other

- Merge pull request 'chore(deps): update actions/checkout action to v6' ([#7](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/7)) from renovate/actions-checkout-6.x into main
- *(deps)* update actions/checkout action to v6
- Run tests during CI
- Merge remote-tracking branch 'origin/renovate/opentelemetry-rust-monorepo' into renovate/tracing-opentelemetry-0.x

## [0.0.33](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/compare/v0.0.32...v0.0.33) - 2026-04-02

### Fixed

- URL protocol duplication
- Fix syntax
- Set git account
- Use nix based release steps

### Other

- Include credentials for push
- Enable verbose release info
- Remove whitespace
- *(deps)* update rust crate toml to v1
- remove leftover bits
- Migrate for Forgejo
- *(deps)* lock file maintenance ([#250](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/250))
- *(deps)* lock file maintenance ([#248](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/248))
- *(deps)* lock file maintenance ([#247](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/247))
- *(deps)* lock file maintenance ([#246](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/246))
- *(deps)* lock file maintenance ([#245](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/245))
- *(deps)* lock file maintenance ([#244](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/244))
- *(deps)* lock file maintenance ([#243](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/243))
- *(deps)* lock file maintenance ([#242](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/242))
- *(deps)* lock file maintenance ([#241](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/241))
- *(deps)* lock file maintenance ([#240](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/240))
- *(deps)* lock file maintenance ([#239](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/239))
- *(deps)* lock file maintenance ([#238](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/238))
- *(deps)* update agenthunt/conventional-commit-checker-action action to v2.0.1 ([#237](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/237))
- *(deps)* lock file maintenance ([#236](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/236))
- *(deps)* lock file maintenance ([#235](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/235))
- *(deps)* lock file maintenance ([#234](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/234))
- *(deps)* lock file maintenance ([#233](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/233))
- *(deps)* lock file maintenance ([#231](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/231))
- *(deps)* lock file maintenance ([#229](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/229))
- *(deps)* lock file maintenance ([#228](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/228))
- *(deps)* lock file maintenance ([#227](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/227))
- *(deps)* lock file maintenance ([#225](https://forgejo.home.cristiano.cloud/philipcristiano/rust_service_conventions/pulls/225))

## [0.0.30](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.29...v0.0.30) - 2025-06-30

### Fixed

- tonic: pick mozilla pki roots
- *(deps)* update rust crate tracing-opentelemetry to 0.31.0

### Other

- Merge remote-tracking branch 'origin/renovate/tracing-opentelemetry-0.x'
- *(deps)* lock file maintenance ([#209](https://github.com/philipcristiano/rust_service_conventions/pull/209))
- *(deps)* lock file maintenance ([#208](https://github.com/philipcristiano/rust_service_conventions/pull/208))
- *(deps)* lock file maintenance ([#207](https://github.com/philipcristiano/rust_service_conventions/pull/207))
- *(deps)* lock file maintenance ([#206](https://github.com/philipcristiano/rust_service_conventions/pull/206))
- *(deps)* lock file maintenance ([#204](https://github.com/philipcristiano/rust_service_conventions/pull/204))
- *(deps)* lock file maintenance ([#202](https://github.com/philipcristiano/rust_service_conventions/pull/202))
- *(deps)* lock file maintenance ([#201](https://github.com/philipcristiano/rust_service_conventions/pull/201))
- *(deps)* lock file maintenance ([#200](https://github.com/philipcristiano/rust_service_conventions/pull/200))
- *(deps)* lock file maintenance ([#199](https://github.com/philipcristiano/rust_service_conventions/pull/199))
- *(deps)* lock file maintenance ([#198](https://github.com/philipcristiano/rust_service_conventions/pull/198))
- *(deps)* lock file maintenance ([#197](https://github.com/philipcristiano/rust_service_conventions/pull/197))
- *(deps)* lock file maintenance ([#196](https://github.com/philipcristiano/rust_service_conventions/pull/196))
- Add example to build

## [0.0.29](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.28...v0.0.29) - 2025-04-03

### Other

- Drop tonic version to match otel

## [0.0.28](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.27...v0.0.28) - 2025-04-03

### Fixed

- *(deps)* update rust crate tonic to 0.13.0

### Other

- Update otel/tracing
- Upgrade tracing-opentelemetry
- Use mozilla TLS roots

## [0.0.27](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.26...v0.0.27) - 2025-03-31

### Fixed

- *(deps)* update rust crate maud to 0.27.0 ([#174](https://github.com/philipcristiano/rust_service_conventions/pull/174))

### Other

- *(deps)* lock file maintenance ([#186](https://github.com/philipcristiano/rust_service_conventions/pull/186))
- *(deps)* lock file maintenance ([#184](https://github.com/philipcristiano/rust_service_conventions/pull/184))
- *(deps)* lock file maintenance ([#183](https://github.com/philipcristiano/rust_service_conventions/pull/183))
- *(deps)* lock file maintenance ([#182](https://github.com/philipcristiano/rust_service_conventions/pull/182))
- *(deps)* lock file maintenance ([#181](https://github.com/philipcristiano/rust_service_conventions/pull/181))
- *(deps)* lock file maintenance ([#180](https://github.com/philipcristiano/rust_service_conventions/pull/180))
- *(deps)* lock file maintenance ([#179](https://github.com/philipcristiano/rust_service_conventions/pull/179))
- *(deps)* lock file maintenance ([#176](https://github.com/philipcristiano/rust_service_conventions/pull/176))
- *(deps)* lock file maintenance ([#175](https://github.com/philipcristiano/rust_service_conventions/pull/175))
- *(deps)* lock file maintenance ([#173](https://github.com/philipcristiano/rust_service_conventions/pull/173))
- *(deps)* lock file maintenance ([#171](https://github.com/philipcristiano/rust_service_conventions/pull/171))
- *(deps)* lock file maintenance ([#169](https://github.com/philipcristiano/rust_service_conventions/pull/169))

## [0.0.26](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.25...v0.0.26) - 2025-01-06

### Other

- Re-support optional OIDCUser

## [0.0.25](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.24...v0.0.25) - 2025-01-06

### Fixed

- *(deps)* update rust crate axum-core to 0.5.0

### Other

- Update for 0.8 axum
- Merge remote-tracking branch 'origin/renovate/tower-cookies-0.x' into renovate/axum-0.x
- Merge remote-tracking branch 'origin/renovate/axum-core-0.x' into renovate/axum-0.x
- *(deps)* lock file maintenance (#165)
- *(deps)* lock file maintenance (#164)
- *(deps)* lock file maintenance (#160)
- *(deps)* lock file maintenance (#159)
- *(deps)* lock file maintenance (#158)
- *(deps)* lock file maintenance (#157)
- *(deps)* lock file maintenance (#156)
- *(deps)* lock file maintenance (#155)
- *(deps)* lock file maintenance (#154)
- *(deps)* lock file maintenance (#152)

## [0.0.24](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.23...v0.0.24) - 2024-12-01

### Fixed

- *(deps)* update rust crate thiserror to v2
- *(deps)* update opentelemetry-rust monorepo to 0.27.0 ([#147](https://github.com/philipcristiano/rust_service_conventions/pull/147))
- oidc: Skip tracing params

### Other

- *(deps)* lock file maintenance ([#151](https://github.com/philipcristiano/rust_service_conventions/pull/151))
- *(deps)* lock file maintenance ([#150](https://github.com/philipcristiano/rust_service_conventions/pull/150))
- *(deps)* lock file maintenance ([#149](https://github.com/philipcristiano/rust_service_conventions/pull/149))
- *(deps)* lock file maintenance ([#146](https://github.com/philipcristiano/rust_service_conventions/pull/146))
- *(deps)* lock file maintenance ([#145](https://github.com/philipcristiano/rust_service_conventions/pull/145))
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.23](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.22...v0.0.23) - 2024-10-16

### Added

- Refresh user if cookie expires

### Fixed

- *(deps)* update rust crate tracing-opentelemetry to 0.27.0
- *(deps)* update opentelemetry-rust monorepo to 0.26.0

### Other

- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.22](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.21...v0.0.22) - 2024-10-03

### Fixed

- oidc: Wrap oidc cookie errors with enum
- Secure cookies

### Other

- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.21](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.20...v0.0.21) - 2024-09-20

### Fixed

- *(deps)* update rust crate tracing-opentelemetry to 0.26.0
- Tracing export over TLS
- Include TLS features for tracing
- *(deps)* update rust crate tower-http to 0.6.0

### Other

- Merge remote-tracking branch 'origin/renovate/tracing-opentelemetry-0.x' into tracing-merge
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.20](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.19...v0.0.20) - 2024-08-27

### Fixed
- oidc: Set cookie age

### Other
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.19](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.18...v0.0.19) - 2024-08-03

### Fixed
- *(deps)* update rust crate tracing-opentelemetry to 0.25.0

### Other
- Merge remote-tracking branch 'origin/renovate/tracing-opentelemetry-0.x' into otel
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.18](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.17...v0.0.18) - 2024-07-15

### Other
- Include function for getting context headermap
- *(deps)* lock file maintenance

## [0.0.17](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.16...v0.0.17) - 2024-07-10

### Added
- `tracing-http` feature with a tower-http tracelayer

### Fixed
- Enabled passing through tracecontext if it exists
- *(deps)* update rust crate opentelemetry-semantic-conventions to 0.15.0
- *(deps)* update rust crate opentelemetry to 0.23.0
- *(deps)* update rust crate serde to 1.0.200
- *(deps)* update rust crate serde_json to 1.0.116
- *(deps)* update rust crate serde to 1.0.199
- *(deps)* update rust crate axum-core to 0.4.3
- *(deps)* update rust crate anyhow to 1.0.82
- *(deps)* update rust crate async-trait to 0.1.80

### Other
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.16](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.15...v0.0.16) - 2024-04-16

### Other
- Include cargo repo url

## [0.0.15](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.14...v0.0.15) - 2024-04-16

### Fixed
- fix!(oidc): Set key via config

### Other
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance
- *(deps)* lock file maintenance

## [0.0.14](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.13...v0.0.14) - 2024-04-03

### Other
- Revert "fix: tracing: Set tracing level to tracing"

## [0.0.13](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.12...v0.0.13) - 2024-04-03

### Fixed
- tracing: Set tracing level to tracing

### Other
- *(deps)* lock file maintenance

## [0.0.12](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.11...v0.0.12) - 2024-03-31

### Fixed
- tracing: Use defaults for resources

## [0.0.11](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.10...v0.0.11) - 2024-03-31

### Other
- Try again for TLS GRPC tracing
- workflow: Remove invalid docker release

## [0.0.10](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.9...v0.0.10) - 2024-03-31

### Other
- Use tls feature

## [0.0.9](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.8...v0.0.9) - 2024-03-31

### Fixed
- tracing: Include https things for reqwest
- *(deps)* update rust crate axum to 0.7.5
- *(deps)* update rust crate openidconnect to 3.5.0

### Other
- Switch to renovate

## [0.0.8](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.7...v0.0.8) - 2024-03-19

### Added
- [**breaking**] oidc: Return scopes/groups

## [0.0.7](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.6...v0.0.7) - 2024-03-19

### Fixed
- oidc: Accept format used by auth0

### Other
- Default for custom scopes/groups

## [0.0.6](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.5...v0.0.6) - 2024-03-16

### Added
- oidc: Remove state from router setup

### Other
- Include lint/fixers

## [0.0.5](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.4...v0.0.5) - 2024-03-12

### Other
- redirect after auth
- oidc-user
- Merge pull request [#16](https://github.com/philipcristiano/rust_service_conventions/pull/16) from philipcristiano/release-plz-2024-03-09T21-41-29Z

## [0.0.4](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.3...v0.0.4) - 2024-03-09

### Other
- Merge pull request [#15](https://github.com/philipcristiano/rust_service_conventions/pull/15) from philipcristiano/oidc-router
- Add axum router

## [0.0.3](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.2...v0.0.3) - 2024-03-09

### Other
- Add missing deps for oidc

## [0.0.2](https://github.com/philipcristiano/rust_service_conventions/compare/v0.0.1...v0.0.2) - 2024-03-09

### Added
- axum oidc login
- tracing

### Fixed
- correct the readme example ([#4](https://github.com/philipcristiano/rust_service_conventions/pull/4))

### Other
- *(deps)* Bump the opentelemetry group with 5 updates
- Use explicit Actions token
- Update to use repo token
- *(deps)* Bump agenthunt/conventional-commit-checker-action
